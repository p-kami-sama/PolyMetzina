import struct
import sys
import os
import subprocess
import re
from PIL import Image 

from obfuscation_techniques import obfuscate_payload

valid_payload_extensions = ['.js', '.php', '.sh']
valid_polyglot_types = [
    'offset-manipulation',  # adds a space before Image data, allowing to insert code 
    'post-append',          # appends the payload after the image data
    'partial-overwrite'     # overwrites a portion of the image data with the payload
]


def get_extension(path: str) -> str:
    return os.path.splitext(path)[1].lower()


# Extracts the bytes from the header
def read_bitmap_header(file_path: str):
    with open(file_path, 'rb') as f:
        c = f.read(14)  # read BMP Header
        f.seek(0)       # Reset file pointer to the beginning
      
        full_header_size = int.from_bytes(c[10:13], byteorder='little')
        header_bytes = f.read(full_header_size)  # Read all the header
        header_data = struct.unpack('<2sIHHIIIIHHIIIIII', header_bytes)
       
        return header_data, header_bytes



# Extract the bytes corresponding to the image that are displayed when opening the file
def extract_raw_image_from_bitmap(file_path: str):
    with open(file_path, 'rb') as f:
        f.seek(10)  # Offset where the image starts
        offset = struct.unpack('<I', f.read(4))[0]
        f.seek(offset)  # Go to the position where the image starts
        bmp_data = f.read()  # Read only the bits of the image
    return bmp_data



# Characters belonging to the end of a comment are replaced by one with a close value
def overwrite_end_image(bitman_raw_image: bytes, end_image: str ,end_image_substitute: str, verbose: bool = False):    
    if end_image.encode('utf-8') in bitman_raw_image:
        if verbose:
            print(f"The character {end_image} was found in the bitmap image, replacing...")
            print("Number of occurrences:", bitman_raw_image.count( end_image.encode('utf-8')) )

        return bitman_raw_image.replace( end_image.encode('utf-8'), end_image_substitute.encode('utf-8') )
    else:
       return bitman_raw_image



# Create a space between the header and the image bytes to hide code
def structural_ensambling_offset_manipulation_lua(carrier_file_path: str, payload_file_path: str, output_file: str, verbose: bool = False, obfuscate: bool = False):
    with open(payload_file_path, 'r') as lua_f:   # open .lua file
        payload_data = lua_f.read()
    if obfuscate:
        payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))

    file_size_field =  """[[--"""
    end_header = """
]]=0
"""
    start_image = """--[["""
    final_code = end_header + payload_data + start_image

    end_image = """]]"""
    end_image_substitute = """]^"""
    
    while ((len(payload_data) + len(end_header.encode('utf-8'))) % 4) != 0:   # must be a multiple of 4
        end_header +=  '0' #  insert character in last position
    code_data = final_code.encode('utf-8')

    full_code_size = len(code_data)

    file_size_field_bytes = file_size_field.encode('utf-8')

    header_data, header_bytes = read_bitmap_header(carrier_file_path)

    bitmap_raw_image = extract_raw_image_from_bitmap(carrier_file_path)
    bitmap_raw_image = overwrite_end_image(bitmap_raw_image, end_image ,end_image_substitute, verbose)

    with open(output_file, "wb") as f:
        # ----- Write BMP Header -----   14 bytes
        f.write(b'BM')  # 2
        f.write(file_size_field_bytes[::-1])  # 4
        #  depends on the application that creates the image, if created manually can be 0
        f.write((header_data[2]).to_bytes(2, 'little'))
        f.write((header_data[3]).to_bytes(2, 'little'))

        f.write((len(header_bytes) + full_code_size).to_bytes(4, 'little'))    # Offset where the pixel array (bitmap data) can be found 

        f.write(header_bytes[14:])  # Copy the rest of the header
       
        f.write(code_data)  # Insert Lua code

        f.write(bitmap_raw_image)  # Copy the original image
        f.write('01]]'.encode('utf-8')) # Add the end of the Lua code



def structural_ensambling_offset_manipulation_bash(carrier_file_path: str, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):
    with open(payload_file_path, 'rb') as bash_f:   # open .bash file
        payload_data = bash_f.read()
    if obfuscate:
        payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))

    file_size_field =  '''

"='''
    end_header = b'''
"
'''

    start_image = b'''
exit
: << 'bmpcomment'
'''
    final_code = end_header + payload_data + start_image

    end_image = '''
bmpcomment
'''
    end_image_substitute = '''
bmpcomment	'''
    
    while ((len(final_code)) % 4) != 0:   # must be a multiple of 4
        final_code +=  b' ' #  insert character in last position
    code_data = final_code

    full_code_size = len(code_data)

    file_size_field_bytes = file_size_field.encode('utf-8')

    header_data, header_bytes = read_bitmap_header(carrier_file_path)

    # to avoid limit cases where the size of the added file just causes a '"' to appear in the size field
    while b'"' in ((len(header_bytes) + full_code_size).to_bytes(4, 'little')) or\
        b'`' in ((len(header_bytes) + full_code_size).to_bytes(4, 'little')):
        code_data +=  b'\n'
        full_code_size = len(code_data)

    bitmap_raw_image = extract_raw_image_from_bitmap(carrier_file_path)
    bitmap_raw_image = overwrite_end_image(bitmap_raw_image, end_image ,end_image_substitute, verbose)

    


    with open(output_file_path, "wb") as f:
        # ----- Write BMP Header -----   14 bytes
        f.write(b'BM')  # 2
        f.write(file_size_field_bytes[::-1])  # 4
        # depends on the application that creates the image, if created manually can be 0
        f.write((header_data[2]).to_bytes(2, 'little'))
        f.write((header_data[3]).to_bytes(2, 'little'))

        f.write((len(header_bytes) + full_code_size).to_bytes(4, 'little'))    # Offset where the pixel array (bitmap data) can be found 
        f.write(header_bytes[14:])  # Copy the rest of the header
       
        f.write(code_data)  # Insert code

        f.write(bitmap_raw_image)  # Copy the original image
        f.write(end_image.encode('utf-8')) # Add the end of the code




def structural_ensambling_offset_manipulation_js(carrier_file_path: str, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):
    with open(payload_file_path, 'rb') as payload_f:
        payload_data = payload_f.read()

    if obfuscate:
        payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))


    file_size_field =  """*/  """
    end_header = """
*/=101;
"""
    start_image = """ \n/*"""
    final_code = end_header.encode('utf-8') + payload_data + start_image.encode('utf-8')

    end_image = """*/"""
    end_image_substitute = """*."""
    
    while ((len(payload_data) + len(end_header.encode('utf-8'))) % 4) != 0:   # must be a multiple of 4
        end_header +=  '0' #  insert character in last position
    code_data = final_code

    full_code_size = len(code_data)

    file_size_field_bytes = file_size_field.encode('utf-8')

    header_data, header_bytes = read_bitmap_header(carrier_file_path)

    bitmap_raw_image = extract_raw_image_from_bitmap(carrier_file_path)
    bitmap_raw_image = overwrite_end_image(bitmap_raw_image, end_image ,end_image_substitute, verbose)

    with open(output_file_path, "wb") as f:
        # ----- Write BMP Header -----   14 bytes
        f.write(b'BM')  # 2
        f.write(file_size_field_bytes[::-1])  # 4
        #  depends on the application that creates the image, if created manually can be 0
        f.write((header_data[2]).to_bytes(2, 'little'))
        f.write((header_data[3]).to_bytes(2, 'little'))      

        f.write((len(header_bytes) + full_code_size).to_bytes(4, 'little'))    # Offset where the pixel array (bitmap data) can be found 

        f.write(header_bytes[14:])  # Copy the rest of the header
       
        f.write(code_data)  # Insert js code

        f.write(bitmap_raw_image)  # Copy the original image
        f.write('01*/'.encode('utf-8')) # Add the end of the js code



# overwrite part of the image with the code
def structural_ensambling_partial_overwrite_lua(carrier_file_path: str, payload_file_path: str, output_file: str, verbose: bool = False, obfuscate: bool = False):

    with open(payload_file_path, 'r') as lua_f:   # open .lua file
        payload_data = lua_f.read()
    if obfuscate:
        payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))


    file_size_field =  """[[--"""
    end_header = """
]]=0
"""
    start_image = """--[["""
    end_image = """]]"""
    end_image_substitute = """]^"""

    required_space = len((end_header + payload_data + start_image + end_image).encode('utf-8'))

    file_size_field_bytes = file_size_field.encode('utf-8')

    header_data, header_bytes = read_bitmap_header(carrier_file_path)

    
    bitman_raw_image = extract_raw_image_from_bitmap(carrier_file_path)

    if len(bitman_raw_image) < required_space:
        print("The size of the bitmap is smaller than the size of the code")
        print("The code cannot be inserted into the bitmap")
        print("Bitmap size:", len(bitman_raw_image), "bytes")
        print("Code size:", len(payload_data), "bytes")
        print("other bytes needed to insert the code:", len(end_header.encode('utf-8')) + len(start_image.encode('utf-8')) + len(end_image), "bytes") 
        sys.exit(1)
    
    bitman_raw_image = overwrite_end_image(bitman_raw_image, end_image ,end_image_substitute, verbose)

    with open(output_file, "wb") as f:
        # ----- Write BMP Header -----   14 bytes
        f.write(b'BM')  # 2
        f.write(file_size_field_bytes[::-1])  # 4 bytes
        f.write(header_bytes[6:])  # Copy the rest of the header
       
        overwrite_start = (end_header + payload_data + start_image).encode('utf-8')
        overwrite_end = end_image.encode('utf-8')

        new_bitmap_raw_image = overwrite_start + bitman_raw_image[len(overwrite_start):]
        new_bitmap_raw_image = new_bitmap_raw_image[:(len(new_bitmap_raw_image)-len(overwrite_end))] + overwrite_end
       
        f.write(new_bitmap_raw_image)  # Insert Lua code





def structural_ensambling_partial_overwrite_js(carrier_file_path: str, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):

    with open(payload_file_path, 'rb') as payload_f:
        payload_data = payload_f.read()
        
    if obfuscate:
        payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))

    file_size_field = """*/  """
    end_header = """\n*/=0;\n"""
    start_image = """\n/*"""
    end_image = """*/"""
    end_image_substitute = """*."""

    file_size_field_bytes = file_size_field.encode('utf-8')
    
    # Texts to inject (JS comments)
    overwrite_start = end_header.encode('utf-8') + payload_data + start_image.encode('utf-8')
    overwrite_end = end_image.encode('utf-8')

    required_space = len(overwrite_start) + len(overwrite_end)

    header_data, header_bytes = read_bitmap_header(carrier_file_path)
    bitman_raw_image = extract_raw_image_from_bitmap(carrier_file_path)

    # --- Dynamic image expansion ---
    if len(bitman_raw_image) < required_space:
        if verbose:
            print("[*] Expanding BMP dimensions to accommodate the code JS...")
            
        extra_bytes_needed = required_space - len(bitman_raw_image)
        
        # Extract dimensions from the DIB header (Standard offsets: Width=18, Height=22, BPP=28)
        width = int.from_bytes(header_bytes[18:22], byteorder='little', signed=True)
        height = int.from_bytes(header_bytes[22:26], byteorder='little', signed=True)
        bpp = int.from_bytes(header_bytes[28:30], byteorder='little', signed=False)
        
        row_size = ((width * bpp + 31) // 32) * 4   # Calculate row size aligned to multiples of 4 bytes
        
        # Calculate rows needed to cover the missing bytes
        rows_to_add = (extra_bytes_needed + row_size - 1) // row_size 
        added_bytes = rows_to_add * row_size
        
        # BMP supports negative height for Top-Down images
        new_height = height + rows_to_add if height > 0 else height - rows_to_add
        
        mutable_header = bytearray(header_bytes)
        mutable_header[22:26] = new_height.to_bytes(4, byteorder='little', signed=True)
        
        # If the image size (Offset 34) is not 0, update it
        img_size = int.from_bytes(mutable_header[34:38], byteorder='little', signed=False)
        if img_size != 0:
            new_img_size = img_size + added_bytes
            mutable_header[34:38] = new_img_size.to_bytes(4, byteorder='little', signed=False)
            
        header_bytes = bytes(mutable_header)
        
        # Fill the image with empty bytes to expand the pixel canvas
        bitman_raw_image += b'\x00' * added_bytes

    # Avoid conflicts with the closing sequence in the raw data
    bitman_raw_image = overwrite_end_image(bitman_raw_image, end_image, end_image_substitute, verbose)

    with open(output_file_path, "wb") as f:
        # Initial 14 bytes: BM + file size (tweaked to a JS comment) + header rest
        f.write(b'BM')  
        f.write(file_size_field_bytes[::-1]) 
        f.write(header_bytes[6:])
       
        # Structural overwrite
        new_bitmap_raw_image = overwrite_start + bitman_raw_image[len(overwrite_start):]
        new_bitmap_raw_image = new_bitmap_raw_image[:(len(new_bitmap_raw_image)-len(overwrite_end))] + overwrite_end
       
        f.write(new_bitmap_raw_image)




def structural_ensambling_partial_overwrite_bash(carrier_file_path: str, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):

    with open(payload_file_path, 'rb') as bash_f:
        payload_data = bash_f.read()
        
    if obfuscate:
        payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))

    file_size_field =  '''

"='''
    end_header = '''
"
'''

    start_image = '''
: << 'bmpcomment'
"""'''

    end_image = '''
bmpcomment
'''
    end_image_substitute = '''
bmpcomment  '''

    file_size_field_bytes = file_size_field.encode('utf-8')
    
    # Overwriting texts to inject
    overwrite_start = end_header.encode('utf-8') + payload_data + start_image.encode('utf-8')
    overwrite_end = end_image.encode('utf-8')

    required_space = len(overwrite_start) + len(overwrite_end)

    header_data, header_bytes = read_bitmap_header(carrier_file_path)
    bitman_raw_image = extract_raw_image_from_bitmap(carrier_file_path)

    
    if len(bitman_raw_image) < required_space:
        if verbose:
            print("[*] Expanding BMP dimensions to accommodate the code...")
            
        extra_bytes_needed = required_space - len(bitman_raw_image)
        
        # Extract dimensions from the DIB header (Standard offsets: Width=18, Height=22, BPP=28)
        width = int.from_bytes(header_bytes[18:22], byteorder='little', signed=True)
        height = int.from_bytes(header_bytes[22:26], byteorder='little', signed=True)
        bpp = int.from_bytes(header_bytes[28:30], byteorder='little', signed=False)
        
        # Calculate row size aligned to multiples of 4 bytes
        row_size = ((width * bpp + 31) // 32) * 4
        
        # Calculate rows needed to cover the missing bytes
        rows_to_add = (extra_bytes_needed + row_size - 1) // row_size 
        added_bytes = rows_to_add * row_size
        
        # BMP supports negative height for Top-Down images
        new_height = height + rows_to_add if height > 0 else height - rows_to_add
        
        mutable_header = bytearray(header_bytes)
        mutable_header[22:26] = new_height.to_bytes(4, byteorder='little', signed=True)
        
        # If the image size (Offset 34) is not 0, it needs to be updated
        img_size = int.from_bytes(mutable_header[34:38], byteorder='little', signed=False)
        if img_size != 0:
            new_img_size = img_size + added_bytes
            mutable_header[34:38] = new_img_size.to_bytes(4, byteorder='little', signed=False)
            
        header_bytes = bytes(mutable_header)
        
        # Fill the image with empty bytes to expand the pixel canvas
        bitman_raw_image += b'\x00' * added_bytes

    bitman_raw_image = overwrite_end_image(bitman_raw_image, end_image, end_image_substitute, verbose)

    with open(output_file_path, "wb") as f:
        # Initial 14 bytes: BM + file size (modified) + header remainder
        f.write(b'BM')  
        f.write(file_size_field_bytes[::-1]) 
        f.write(header_bytes[6:])
       
        # Structural overwriting
        new_bitmap_raw_image = overwrite_start + bitman_raw_image[len(overwrite_start):]
        new_bitmap_raw_image = new_bitmap_raw_image[:(len(new_bitmap_raw_image)-len(overwrite_end))] + overwrite_end
       
        f.write(new_bitmap_raw_image)




def structural_ensambling_post_append_js(carrier_file_path: str, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):

    with open(payload_file_path, 'rb') as payload_f:
        payload_data = payload_f.read()

    if obfuscate:
        payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))


    file_size_field =  """*/  """
    end_header = """
*/=101;
"""
    start_image = """  /*"""
    final_code = end_header + start_image

    end_image = """*/"""
    end_image_substitute = """*."""
    
    while (len(end_header.encode('utf-8')) % 4) != 0:   # must be a multiple of 4
        end_header +=  '0' #  insert character in last position
    code_data = final_code.encode('utf-8')

    full_code_size = len(code_data)

    file_size_field_bytes = file_size_field.encode('utf-8')

    header_data, header_bytes = read_bitmap_header(carrier_file_path)

    bitmap_raw_image = extract_raw_image_from_bitmap(carrier_file_path)
    bitmap_raw_image = overwrite_end_image(bitmap_raw_image, end_image ,end_image_substitute, verbose)

    with open(output_file_path, "wb") as f:
        # ----- Write BMP Header -----   14 bytes
        f.write(b'BM')  # 2
        f.write(file_size_field_bytes[::-1])  # 4
        #  depends on the application that creates the image, if created manually can be 0
        f.write((header_data[2]).to_bytes(2, 'little'))
        f.write((header_data[3]).to_bytes(2, 'little'))

        f.write((len(header_bytes) + full_code_size).to_bytes(4, 'little'))    # Offset where the pixel array (bitmap data) can be found 

        f.write(header_bytes[14:])  # Copy the rest of the header
       
        f.write(code_data)  # Insert js code

        f.write(bitmap_raw_image)  # Copy the original image
        f.write('01*/\n'.encode('utf-8')) # Add the end of the js code

        f.write(payload_data)  # Insert code




def structural_ensambling_post_append_bash(carrier_file_path: str, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):
    with open(payload_file_path, 'rb') as bash_f:   # open .bash file
        payload_data = bash_f.read()
    if obfuscate:
        payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))

    file_size_field =  '''

"='''
    end_header = '''
"
'''

    start_image = '''
: << 'bmpcomment'
"""'''
    final_code = end_header + start_image

    end_image = '''
bmpcomment
'''
    end_image_substitute = '''
bmpcomment	'''
    
    while ( len(end_header.encode('utf-8')) % 4) != 0:   # must be a multiple of 4
        end_header +=  ' ' #  insert character in last position
    code_data = final_code.encode('utf-8')

    full_code_size = len(code_data)

    file_size_field_bytes = file_size_field.encode('utf-8')

    header_data, header_bytes = read_bitmap_header(carrier_file_path)

    bitmap_raw_image = extract_raw_image_from_bitmap(carrier_file_path)
    bitmap_raw_image = overwrite_end_image(bitmap_raw_image, end_image ,end_image_substitute, verbose)

    with open(output_file_path, "wb") as f:
        # ----- Write BMP Header -----   14 bytes
        f.write(b'BM')  # 2
        f.write(file_size_field_bytes[::-1])  # 4

        f.write((header_data[2]).to_bytes(2, 'little'))      #  depends on the application that creates the image, if created manually can be 0
        f.write((header_data[3]).to_bytes(2, 'little'))

        f.write((len(header_bytes) + full_code_size).to_bytes(4, 'little'))    # Offset where the pixel array (bitmap data) can be found 

        f.write(header_bytes[14:])  # Copy the rest of the header
       
        f.write(code_data)  # Insert code

        f.write(bitmap_raw_image)  # Copy the original image
        f.write(end_image.encode('utf-8')) # Add end of the code
        f.write(payload_data)  # Insert payload 








def structural_ensambling_partial_overwrite_php(carrier_file_path: str, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):

    with open(payload_file_path, 'r') as bash_f:
        payload_data = bash_f.read()

    # Remove declare(strict_types=1); because it breaks the Polyglot
    payload_data = re.sub(r'declare\s*\(\s*strict_types\s*=\s*[01]\s*\)\s*;', '', payload_data, flags=re.IGNORECASE)

    if obfuscate:
        payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))
    else:
        payload_data = payload_data.encode('utf-8')

    payload_data = payload_data.rstrip()
    if payload_data.endswith(b"?>"):
        payload_data = payload_data[:-2].strip()

    file_size_field =  '''    '''
    end_header = ''' '''

    start_image = "\n__halt_compiler();\n"



    file_size_field_bytes = file_size_field.encode('utf-8')
    
    # Overwriting texts to inject
    overwrite_start = end_header.encode('utf-8') + payload_data + start_image.encode('utf-8')

    required_space = len(overwrite_start)

    header_data, header_bytes = read_bitmap_header(carrier_file_path)
    bitman_raw_image = extract_raw_image_from_bitmap(carrier_file_path)

    # expand image
    if len(bitman_raw_image) < required_space:
        if verbose:
            print("[*] Expanding BMP dimensions to accommodate the code...")
            
        extra_bytes_needed = required_space - len(bitman_raw_image)
        
        # Extract dimensions from the DIB header (Standard offsets: Width=18, Height=22, BPP=28)
        width = int.from_bytes(header_bytes[18:22], byteorder='little', signed=True)
        height = int.from_bytes(header_bytes[22:26], byteorder='little', signed=True)
        bpp = int.from_bytes(header_bytes[28:30], byteorder='little', signed=False)
        
        # Extract dimensions from the DIB header (Standard offsets: Width=18, Height=22, BPP=28)
        row_size = ((width * bpp + 31) // 32) * 4
        
        # Calculate rows needed to cover the missing bytes
        rows_to_add = (extra_bytes_needed + row_size - 1) // row_size 
        added_bytes = rows_to_add * row_size
        
        # BMP supports negative height for Top-Down images
        new_height = height + rows_to_add if height > 0 else height - rows_to_add
        
        mutable_header = bytearray(header_bytes)
        mutable_header[22:26] = new_height.to_bytes(4, byteorder='little', signed=True)
        
        # If the image size (Offset 34) is not 0, it needs to be updated
        img_size = int.from_bytes(mutable_header[34:38], byteorder='little', signed=False)
        if img_size != 0:
            new_img_size = img_size + added_bytes
            mutable_header[34:38] = new_img_size.to_bytes(4, byteorder='little', signed=False)
            
        header_bytes = bytes(mutable_header)
        
        # Fill the image with empty bytes to expand the pixel canvas
        bitman_raw_image += b'\x00' * added_bytes

    

    with open(output_file_path, "wb") as f:
        # Initial 14 bytes: BM + file size (modified) + header remainder
        f.write(b'BM')  
        f.write(file_size_field_bytes[::-1]) 
        f.write(header_bytes[6:])
       
        # Structural overwriting
        new_bitmap_raw_image = overwrite_start + bitman_raw_image[len(overwrite_start):]
        new_bitmap_raw_image = new_bitmap_raw_image[:(len(new_bitmap_raw_image))]
       
        f.write(new_bitmap_raw_image)

    # If the hph code contains HTML, this allows PHP to run smoothly without misinterpreting the HTML.
    if not structural_validation(output_file_path, '.php', verbose=False, silent=True):
        
        with open(output_file_path, "wb") as f:

            f.write(b'BM')  
            f.write(file_size_field_bytes[::-1]) 
            f.write(header_bytes[6:])
        
            # Structural overwriting
            overwrite_start += b'''\n<?php\n__halt_compiler();\n?>\n'''
            new_bitmap_raw_image = overwrite_start + bitman_raw_image[len(overwrite_start):]
            new_bitmap_raw_image = new_bitmap_raw_image[:(len(new_bitmap_raw_image))]
        
            f.write(new_bitmap_raw_image)






def structural_ensambling_post_append_php(carrier_file_path: str, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):
    with open(payload_file_path, 'r') as payload_f:
        payload_data = payload_f.read()
            
    # Remove declare(strict_types=1); because it breaks the Polyglot
    payload_data = re.sub(r'declare\s*\(\s*strict_types\s*=\s*[01]\s*\)\s*;', '', payload_data, flags=re.IGNORECASE)

    if obfuscate:
        payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))
    else:
        payload_data = payload_data.encode('utf-8')

    payload_data = payload_data.rstrip()
    if payload_data.endswith(b"?>"):
        payload_data = payload_data[:-2].strip()

    # remove opening label only if it is not present
    if  payload_data.startswith(b"<?php"):
        payload_data = payload_data[5:len(payload_data)].strip()

    file_size_field =  '''    '''
    pre_image_code = b'''
<?php
$str = <<<'bmpcomment'
'''
    
    while ( len(pre_image_code) % 4) != 0:   # must be a multiple of 4
        pre_image_code +=  b' '
     

    pre_image_code_size = len(pre_image_code)

    file_size_field_bytes = file_size_field.encode('utf-8')

    header_data, header_bytes = read_bitmap_header(carrier_file_path)

    bitmap_raw_image = extract_raw_image_from_bitmap(carrier_file_path)
    bitmap_raw_image = overwrite_end_image(bitmap_raw_image, "?>" ,"?=", verbose)
    bitmap_raw_image = overwrite_end_image(bitmap_raw_image, "bmpcomment" ,"bmpcommenu", verbose)

    with open(output_file_path, "wb") as f:
        # ----- Write BMP Header -----   14 bytes
        f.write(b'BM')  # 2
        f.write(file_size_field_bytes[::-1])  # 4
        #  depends on the application that creates the image, if created manually can be 0
        f.write((header_data[2]).to_bytes(2, 'little'))
        f.write((header_data[3]).to_bytes(2, 'little'))

        f.write((len(header_bytes) + pre_image_code_size).to_bytes(4, 'little'))    # Offset where the pixel array (bitmap data) can be found 

        f.write(header_bytes[14:])  # Copy the rest of the header
       
        f.write(pre_image_code)  # Insert code before image array

        f.write(bitmap_raw_image)  # Copy the original image
        f.write(b"\nbmpcomment;\n") # Add the end comment
        f.write(payload_data)  # Insert code
        f.write(b"\n?>")




def structural_ensambling_offset_manipulation_php(carrier_file_path: str, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):
    with open(payload_file_path, 'r') as php_f:   
        payload_data = php_f.read()

    # Remove declare(strict_types=1); because it breaks the Polyglot
    payload_data = re.sub(r'declare\s*\(\s*strict_types\s*=\s*[01]\s*\)\s*;', '', payload_data, flags=re.IGNORECASE)

    if obfuscate:
        payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))
    else:
        payload_data = payload_data.encode('utf-8')

    payload_data = payload_data.rstrip()
    
    if payload_data.endswith(b"?>"):
        payload_data = payload_data[:-2].strip()
    

    # Add opening label if it is not present
    if not payload_data.startswith(b"<?php"):
        payload_data = b"<?php\n" + payload_data


    file_size_field =  '''    '''
    end_header = b'''\n'''
    
    start_image = b'''\n__halt_compiler();\n'''
  
    final_code = end_header + payload_data + start_image

    end_image = ''''''
    end_image_substitute = ''''''
    
    while ((len(final_code)) % 4) != 0:   # must be a multiple of 4
        final_code +=  b' '
    code_data = final_code

    full_code_size = len(code_data)

    file_size_field_bytes = file_size_field.encode('utf-8')

    header_data, header_bytes = read_bitmap_header(carrier_file_path)

    # to avoid limit cases where the size of the added file just causes a '"' to appear in the size field
    while b'"' in ((len(header_bytes) + full_code_size).to_bytes(4, 'little')) or\
        b'`' in ((len(header_bytes) + full_code_size).to_bytes(4, 'little')):
        code_data +=  b'\n'
        full_code_size = len(code_data)

    bitmap_raw_image = extract_raw_image_from_bitmap(carrier_file_path)
    bitmap_raw_image = overwrite_end_image(bitmap_raw_image, end_image ,end_image_substitute, verbose)


    with open(output_file_path, "wb") as f:
        # ----- Write BMP Header -----   14 bytes
        f.write(b'BM')  # 2
        f.write(file_size_field_bytes[::-1])  # 4
        #  depends on the application that creates the image, if created manually can be 0
        f.write((header_data[2]).to_bytes(2, 'little'))
        f.write((header_data[3]).to_bytes(2, 'little'))

        f.write((len(header_bytes) + full_code_size).to_bytes(4, 'little'))    # Offset where the pixel array (bitmap data) can be found 
        f.write(header_bytes[14:])  # Copy the rest of the header
       
        f.write(code_data)  # Insert php code

        f.write(bitmap_raw_image)  # Copy the original image
        f.write(end_image.encode('utf-8')) # Add the end of the phh code

    # If the PHP code is combined with HTML, this variation makes it work
    if not structural_validation(output_file_path, '.php', verbose=False, silent=True):
        
        with open(output_file_path, "wb") as f:

            f.write(b'BM')  # 2
            f.write(file_size_field_bytes[::-1])  # 4

            f.write((header_data[2]).to_bytes(2, 'little'))
            f.write((header_data[3]).to_bytes(2, 'little'))

            f.write((len(header_bytes) + full_code_size).to_bytes(4, 'little'))    # Offset where the pixel array (bitmap data) can be found 
            f.write(header_bytes[14:])  # Copy the rest of the header
        
            f.write(code_data)  # Insert php code
            f.write(b'''\n<?php\n__halt_compiler();\n?>\n''')

            f.write(bitmap_raw_image)  # Copy the original image
            f.write(end_image.encode('utf-8')) # Add the end of the ph code
            
                    
                
            







def structural_ensambling(carrier_file_path: str, payload_file_path: str, output_file_path: str, polyglot_type: str, verbose: bool = False, obfucate: bool = False):

    if polyglot_type == 'offset-manipulation':
        if get_extension(payload_file_path) == '.js':
            structural_ensambling_offset_manipulation_js(carrier_file_path, payload_file_path, output_file_path, verbose, obfucate)
        elif get_extension(payload_file_path) == '.sh':
            structural_ensambling_offset_manipulation_bash(carrier_file_path, payload_file_path, output_file_path, verbose, obfucate)
        elif get_extension(payload_file_path) == '.php':
            structural_ensambling_offset_manipulation_php(carrier_file_path, payload_file_path, output_file_path, verbose)
        elif get_extension(payload_file_path) == '.lua':
            structural_ensambling_offset_manipulation_lua(carrier_file_path, payload_file_path, output_file_path, verbose)
        
    elif polyglot_type == 'post-append':
        if get_extension(payload_file_path) == '.js':
            structural_ensambling_post_append_js(carrier_file_path, payload_file_path, output_file_path, verbose, obfucate)
        elif get_extension(payload_file_path) == '.sh':
            structural_ensambling_post_append_bash(carrier_file_path, payload_file_path, output_file_path, verbose, obfucate)
        elif get_extension(payload_file_path) == '.php':
            structural_ensambling_post_append_php(carrier_file_path, payload_file_path, output_file_path, verbose, obfucate)


    elif polyglot_type == 'partial-overwrite':
        if get_extension(payload_file_path) == '.js':
            structural_ensambling_partial_overwrite_js(carrier_file_path, payload_file_path, output_file_path, verbose, obfucate)
        elif get_extension(payload_file_path) == '.lua':
            structural_ensambling_partial_overwrite_lua(carrier_file_path, payload_file_path, output_file_path, verbose)
        elif get_extension(payload_file_path) == '.sh':
            structural_ensambling_partial_overwrite_bash(carrier_file_path, payload_file_path, output_file_path, verbose, obfucate)
        elif get_extension(payload_file_path) == '.php':
            structural_ensambling_partial_overwrite_php(carrier_file_path, payload_file_path, output_file_path, verbose, obfucate)
        
















# Analyze the CARRIER structure and the payload file to determine if they are suitable for the specified polyglot type, and extract necessary information for the merging process.
def format_parsing(carrier_file_path: str, payload_file_path: str, polyglot_type: str, verbose: bool = False):
    
    # 1. Verify file extensions and types
    if get_extension(carrier_file_path) != '.bmp':
        print("Invalid bitmap file type. The input file must have a .bmp extension.")
        return False, None, 0
    elif get_extension(payload_file_path) not in valid_payload_extensions:
        print(f"Invalid payload file type. Must be one of the following: {', '.join(valid_payload_extensions)}.")
        return False, None, 0
    elif polyglot_type not in valid_polyglot_types:
        print(f"Invalid polyglot type. Must be one of the following: {', '.join(valid_polyglot_types)}.")
        return False, None, 0

    # 2. Define the path for the new copy of the image
    base_name, ext = os.path.splitext(carrier_file_path)
    copied_carrier_path = f"{base_name}_uncompressed_copy{ext}"

    try:
        # 3. Open the image to check format and remove compression/color tables
        with Image.open(carrier_file_path) as img:
            
            # Verify if the actual file structure is a BMP, regardless of the extension
            if img.format != 'BMP':
                print("[ERROR]: The file is not a valid BMP image despite the .bmp extension.")
                return False, None, 0

            # Convert to "RGB". This automatically removes any color palettes (intermediate tables)
            # and uncompresses any RLE compression, forcing direct 24-bit color (3 bytes per pixel).
            img = img.convert("RGB")
            
            # Save the new normalized, uncompressed image to the copy path
            img.save(copied_carrier_path, format="BMP")
            
            # 4. Calculate the size of the pixel array (image data only)
            width, height = img.size
            # 3 bytes per pixel (Red, Green, Blue) in standard 24-bit uncompressed RGB
            pixel_array_bytes = width * height * 3 

            if polyglot_type == 'partial-overwrite':
                # For 'partial-overwrite' type, we might want to check if the payload can fit within the pixel array size
                with open(payload_file_path, 'rb') as payload_file:
                    payload_data = payload_file.read()
                    payload_size = len(payload_data)

                    if verbose:
                        print(f"Payload size: {payload_size} bytes")
                    
            if verbose:
                print(f"Image dimensions: {width}x{height} pixels")
                print(f"Total pixel array size (uncompressed image data): {pixel_array_bytes} bytes")
                
        # Return True for success, along with the new file path and the pixel array size
        return True, copied_carrier_path, pixel_array_bytes

    except Exception as e:
        print(f"[ERROR]: Failed to parse or process the bitmap image: {e}")
        return False, None, 0



# Checks if the output file is a valid BMP image
def valid_bmp_file(ruta_archivo: str) -> bool:
    try:
        with Image.open(ruta_archivo) as img:
            img.verify()
            return img.format == 'BMP'
    except Exception as e:
        print(f"[ERROR]: Corrupt or invalid file: {e}")
        return False


# Validate the structure of the output file after merging
def structural_validation(output_file_path: str, payload_extension: str, verbose: bool = False, silent: bool = False) -> bool:

    if verbose:
            print(f"\nStarting structural validation for {output_file_path} with payload type {payload_extension}...")

    if not valid_bmp_file(output_file_path):
        print(f"[ERROR]: Output file is not a valid BMP after merging.")
        return False


    if payload_extension == '.sh':
        try:
            # bash -n only checks the syntax of the script without executing it
            resultado = subprocess.run(
                ["bash", "-n", output_file_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )

            if  len(resultado.stderr.decode()) != 0:
                print("[WARNING]: Structural validation failed for bash script payload.")
                return False
            elif verbose:
                print("Structural validation passed for bash script payload.")
            return True
        except Exception:
            print("[WARNING]: Structural validation failed for bash script payload.")
            return False

    elif payload_extension == '.js':    
        try:
            # We use qjsc (the QuickJS compiler) to validate the syntax.
            # -e: exports to C (only compiles, does not execute)
            # -o os.devnull: discards the generated file; we only want the status code.
            resultado = subprocess.run(
                ["qjsc", "-e", "-o", os.devnull, output_file_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            
            result = resultado.returncode == 0
            if not result:
                print("[WARNING]: Structural validation failed for JavaScript payload (via QuickJS).")
            elif verbose:
                print("Structural validation passed for JavaScript payload (via QuickJS).")
                
            
            return result

        except FileNotFoundError:
            print("[WARNING]: 'qjsc' not found. Is QuickJS installed and added to PATH?")
            return False
        except Exception as e:
            print(f"[WARNING]: Error during QuickJS validation: {e}")
            return False


    elif payload_extension == '.php':
        try:
            resultado = subprocess.run(
                ["php", "-l", output_file_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            if silent and  resultado.returncode != 0:
                return False
            if resultado.returncode != 0:
                print("[WARNING]: Structural validation failed for PHP script.")
                return False
            elif verbose:
                print("Structural validation passed for PHP script.")
                return True
            else:
                return True
        except FileNotFoundError:
            print("[WARNING]: 'php' not found. Is the php utility installed and added to PATH?")
            return False
        except Exception as e:
            print(f"[WARNING]: Error during PHP validation: {e}")
            return False
    


    elif payload_extension == '.lua':
        try:
            # 'luac -p' parses the script and checks for syntax errors without executing it
            resultado = subprocess.run(
                ["luac", "-p", output_file_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )

            # We check both stderr length and the return code for maximum reliability.
            # A non-zero return code or any output in stderr indicates a syntax error.
            if len(resultado.stderr.decode().strip()) != 0 or resultado.returncode != 0:
                print("[WARNING]: Structural validation failed for lua script payload.")
                return False
            elif verbose:
                print("Structural validation passed for lua script payload.")
            return True
            
        except FileNotFoundError:
            # Specific exception in case 'luac' is not installed on the host system
            print("[WARNING]: 'luac' command not found. Please install lua to enable validation.")
            return False
        except Exception:
            print("[WARNING]: Structural validation failed for lua script payload.")
            return False

    else:
        print(f'[WARNING]: payload extension {payload_extension} not recognized.')
        return False        



def merge_bitmap(carrier_file_path: str, payload_file_path: str, output_file_path: str, polyglot_type: str, verbose: bool = False, obfuscate: bool = False):

    # Validate that input files exist and have the correct extensions
    if not os.path.isfile(carrier_file_path) or get_extension(carrier_file_path) != '.bmp':
        print("[ERROR]: The carrier file does not exist or is not a file. The carrier file must be a BMP image with a .bmp extension.")
        sys.exit(1)
    elif get_extension(payload_file_path) not in valid_payload_extensions:
        print(f"[ERROR]: The payload file must be one of the following: {', '.join(valid_payload_extensions)}.")
        sys.exit(1)

    # Validate the polyglot type
    polyglot_type = polyglot_type.lower()
    if polyglot_type not in valid_polyglot_types or polyglot_type == "original":
        print(f"[ERROR]: Invalid polyglot type. Must be one of the following: {', '.join(valid_polyglot_types)}")
        sys.exit(1)


    if polyglot_type != 'original':
        print(f"[*] Executing {polyglot_type.upper()} algorithm...")
    elif obfuscate:
        print("[*] Executing ORIGINAL algorithm with OBFUSCATION...")
    else:
        print("[*] Executing ORIGINAL algorithm (without obfuscation)...")

    if polyglot_type == "original":
            
        with open(payload_file_path, 'rb') as payload_f:
                payload_data = payload_f.read()
        
        if obfuscate:
            payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))
        # if -t original and no -o, we simply copy the payload to the output file without modifying it
        with open(output_file_path, 'wb') as output_f:
            output_f.write(payload_data)  

    else:
        # new_carrier_path is a temporary copy of the original uncompressed image, used to insert the data
        success, new_carrier_path, pixel_array_size = format_parsing(carrier_file_path, payload_file_path, polyglot_type, verbose)
        

        if success:
            print(f"Successfully processed the bitmap. New file: {new_carrier_path}, Pixel array size: {pixel_array_size} bytes")

            structural_ensambling(new_carrier_path, payload_file_path, output_file_path, polyglot_type, verbose, obfuscate)

            if os.path.isfile(new_carrier_path):
                os.remove(new_carrier_path)
                
            if structural_validation(output_file_path, get_extension(payload_file_path), True):
            
                print(f"Successfully created the polyglot bitmap: {output_file_path}")
            else:
                print("The output file is not a valid BMP after merging.")
        else:
            print("Failed to process the bitmap.")
