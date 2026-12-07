import struct
from pathlib import Path
import os
import zipfile
import sys
import subprocess
import re
from obfuscation_techniques import obfuscate_payload
valid_payload_extensions = ['.sh', '.php']
valid_polyglot_types =  ['pre-append', 'post-append', 'offset-manipulation', 'comment-insertion']



# return the file extension in lowercase, including the dot (e.g., '.zip')
def get_extension(path: str) -> str:
    return os.path.splitext(path)[1].lower()



# Parses the ZIP structure safely and fix the offsets of the pointers in the Central Directory and EOCD
def active_manipulation(zip_data: bytearray, offset_shift: int) -> bytearray:

    # 1. Search for the End of Central Directory (EOCD) from the end of the file
    eocd_offset = zip_data.rfind(b"PK\x05\x06")
    if eocd_offset == -1:
        raise ValueError("[ERROR]: EOCD not found. The ZIP structure may be corrupted or not a valid ZIP file.")

    # Extract information from the EOCD (Bytes 10 to 20)
    num_records = struct.unpack("<H", zip_data[eocd_offset + 10 : eocd_offset + 12])[0]
    cd_offset = struct.unpack("<I", zip_data[eocd_offset + 16 : eocd_offset + 20])[0]

    if cd_offset == 0xFFFFFFFF:
        raise NotImplementedError("[ERROR]: ZIP64 format is not supported in this implementation.")

    # 2. Update the main pointer of the EOCD
    new_cd_offset = cd_offset + offset_shift
    zip_data[eocd_offset + 16 : eocd_offset + 20] = struct.pack("<I", new_cd_offset)

    # 3. Iterate record by record through the Central Directory
    current_offset = cd_offset
    for i in range(num_records):
        # Check that we are at a real header (PK\x01\x02)
        if zip_data[current_offset : current_offset + 4] != b"PK\x01\x02":
            raise ValueError(f"[ERROR]: Corrupted structure: CDH expected at offset {current_offset}")

        # Read the current offset and add the shift
        local_header_offset = struct.unpack("<I", zip_data[current_offset + 42 : current_offset + 46])[0]
        new_local_header_offset = local_header_offset + offset_shift

        # Overwrite the offset
        zip_data[current_offset + 42 : current_offset + 46] = struct.pack("<I", new_local_header_offset)

        # Calculate the exact size of this record to skip to the next
        filename_len = struct.unpack("<H", zip_data[current_offset + 28 : current_offset + 30])[0]
        extra_field_len = struct.unpack("<H", zip_data[current_offset + 30 : current_offset + 32])[0]
        comment_len = struct.unpack("<H", zip_data[current_offset + 32 : current_offset + 34])[0]

        # 46 fixed bytes of header + variable parts
        record_size = 46 + filename_len + extra_field_len + comment_len
        current_offset += record_size

    return zip_data


def structural_ensambling_bash_pre_append( zip_file_path: str, bash_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):

    # Load the ZIP and Bash files
    with open(zip_file_path, "rb") as zip_f:
        if verbose:
            print("Reading ZIP file...")
        zip_data = bytearray(zip_f.read())

    with open(bash_file_path, "rb") as sh_f:
        if verbose:
            print("Reading shell script file...")
        bash_code = sh_f.read()

    if obfuscate:
        bash_code = obfuscate_payload(bash_code, get_extension(bash_file_path))

    # Look for the bash shebang and add it if missing
    if not bash_code.startswith(
        b"#!/bin/bash"
    ) and not bash_code.startswith(b"#!/usr/bin/env bash"):
        bash_header = b"#!/bin/bash\n"
    else:
        bash_header = b""

    # Clean up the bash code to ensure it doesn't interfere with the ZIP structure
    bash_end = b"\nexit 0\n: <<'zipcomment'\n"

    # 1. Calculate the complete Bash block and its exact size
    bash_data = bash_header + bash_code + bash_end
    offset_shift = len(bash_data)

    # 2. Correct the ZIP offsets to account for the added Bash header
    if verbose:
        print(f"Recalculating ZIP offsets (+{offset_shift} bytes)...") 
    try:
        adjusted_zip_data = active_manipulation(zip_data, offset_shift)
    except Exception as e:
        print(e)

    # 3. Merge the Bash code with the corrected ZIP structure
    if verbose:
        print("Creating polyglot file...")
    polyglot_data = bash_data + adjusted_zip_data + b"\nzipcomment\n"
    # Save the final file
    Path(output_file_path).write_bytes(polyglot_data)
    if verbose:
        print(f"[+] File saved successfully: {output_file_path}")






# Inserts a Bash script at the end of the ZIP file
def structural_ensambling_bash_post_append(zip_file_path: str, bash_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):
    zip_bytes = bytearray(Path(zip_file_path).read_bytes())
    with open(bash_file_path, "rb") as sh_f:
        if verbose:
            print("Reading shell script file...")
        bash_code = sh_f.read()

    if obfuscate:
        bash_code = obfuscate_payload(bash_code, get_extension(bash_file_path))

    EOCD_SIGNATURE = b"\x50\x4B\x05\x06"  # PK\x05\x06
    MAX_EOCD_SEARCH = 65536  # EOCD can be at most 64 KiB from the end

    if verbose:
        print("Inserting Bash script at the end of the file...")

    # Search for EOCD at the end of the original file
    start_search = max(0, len(zip_bytes) - MAX_EOCD_SEARCH)
    eocd_offset = zip_bytes.rfind(EOCD_SIGNATURE, start_search)

    if eocd_offset == -1:
        raise ValueError("No EOCD found. Not a valid ZIP file.")
    else:
        if verbose:
            print(f"EOCD found at offset {eocd_offset}")

    # Read current ZIP comment size
    comment_length_offset = eocd_offset + 20  # offset of the "ZIP file comment length" field
    old_comment_length = struct.unpack_from("<H", zip_bytes, comment_length_offset)[0]

    # Build new comment (Bash script)
    start_bash_comment = '''#!/bin/bash\n
: <<'zipcomment'
'''.encode("utf-8")

    end_bash_comment = """\nzipcomment\n"""
    bash_comment = end_bash_comment.encode("utf-8") + bash_code + b"\nexit 0\n"

    new_comment_length = len(bash_comment)

    # if new_comment_length > 0xFFFF:
    #     raise ValueError("The comment is too long. The maximum allowed is 65535 bytes.")

    # 1. Update the comment length field in the original EOCD
    # struct.pack_into("<H", zip_bytes, comment_length_offset, new_comment_length)
    # if verbose:
    #     print(f"Old comment length: {old_comment_length}, New comment length: {new_comment_length}")

    # 2. Recalculate the offsets of the structure while the original file is intact
    zip_bytes = active_manipulation(zip_bytes, len(start_bash_comment))
 
    # 3. Finally, concatenate the parts (The header at the beginning and the comment at the end)
    polyglot_bytes = bytearray(start_bash_comment) + zip_bytes[:eocd_offset + 22] + bytearray(bash_comment)

    # Save the resulting file
    Path(output_file_path).write_bytes(polyglot_bytes)




# insert bash script as a comment in the first file compressed of the ZIP
def structural_ensambling_bash_comment_insertion(zip_file_path: str, bash_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):

    # Load the ZIP and Bash files
    zip_bytes = bytearray(Path(zip_file_path).read_bytes())
    bash_code = Path(bash_file_path).read_bytes()

    if obfuscate:
        bash_code = obfuscate_payload(bash_code, get_extension(bash_file_path))

    EOCD_SIGNATURE = b"\x50\x4B\x05\x06"
    MAX_EOCD_SEARCH = 65536

    if verbose:
        print("[*] Inserting Bash script as comment in the first file of the ZIP...")

    # 1. Search for the End of Central Directory (EOCD)
    start_search = max(0, len(zip_bytes) - MAX_EOCD_SEARCH)
    eocd_offset = zip_bytes.rfind(EOCD_SIGNATURE, start_search)

    if eocd_offset == -1:
        raise ValueError("[ERROR]: EOCD not found. Invalid ZIP file.")
    
    # 2. Read pointers and sizes from the EOCD
    cd_size = struct.unpack_from("<I", zip_bytes, eocd_offset + 12)[0]
    cd_offset = struct.unpack_from("<I", zip_bytes, eocd_offset + 16)[0]

    # 3. Read the structure of the FIRST Central Directory Header (CDH)
    if zip_bytes[cd_offset : cd_offset + 4] != b"PK\x01\x02":
        raise ValueError("[ERROR]: The first record of the Central Directory is corrupt or does not exist.")

    # Extract the dynamic lengths of this specific record
    filename_len = struct.unpack_from("<H", zip_bytes, cd_offset + 28)[0]
    extra_len = struct.unpack_from("<H", zip_bytes, cd_offset + 30)[0]
    old_comment_len = struct.unpack_from("<H", zip_bytes, cd_offset + 32)[0]

    # Calculate exactly at which byte this file's comment starts
    cd_comment_start = cd_offset + 46 + filename_len + extra_len

    # 4. Prepare the Bash blocks (We use a complex delimiter to avoid collisions)
    DELIMITER = b"_POLYGLOT_EOF_"
    
    # This goes at byte 0 of the final file
    start_bash_comment = b"#!/bin/bash\n: <<'" + DELIMITER + b"'\n"
    
    # This goes inside the ZIP file's comment
    bash_comment = b"\n" + DELIMITER + b"\n" + bash_code + b"\nexit 0\n"

    new_comment_length = len(bash_comment)
    if new_comment_length > 0xFFFF:
        raise ValueError(f"[ERROR]: The script is too large ({new_comment_length} bytes). The maximum in a ZIP file is 65535 bytes.")

    if verbose:
        print(f"  [+] Previous comment size: {old_comment_len} | New: {new_comment_length}")

    # 5. ADJUST GLOBAL OFFSETS
    zip_bytes = active_manipulation(zip_bytes, len(start_bash_comment))

    # 6. UPDATE THE HEADERS (In-place)
    # Overwrite the comment size in the record of this file
    struct.pack_into("<H", zip_bytes, cd_offset + 32, new_comment_length)

    # The Central Directory is now larger (or smaller). We need to reflect this in the EOCD.
    size_diff = new_comment_length - old_comment_len
    new_cd_size = cd_size + size_diff
    struct.pack_into("<I", zip_bytes, eocd_offset + 12, new_cd_size)

    # 7. ensamblate the polyglot file: Bash header + ZIP up to the comment + Our Bash script + Rest of the ZIP
    polyglot_bytes = (
        start_bash_comment + 
        zip_bytes[:cd_comment_start] + 
        bash_comment + 
        zip_bytes[cd_comment_start + old_comment_len:]
    )

    # save the  polyglot file
    Path(output_file_path).write_bytes(polyglot_bytes)
    
    if verbose:
        print(f"[+] Polyglot generated and packaged successfully: {output_file_path}")






def structural_ensambling_bash_offset_manipulation(zip_file_path: str, bash_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):
    """
    Creates a valid ZIP/Bash polyglot by placing the Bash payload between
    the Local Files and the Central Directory. This maintains the EOCD distance
    calculation that strict parsers like 'unzip' and '7z' rely on.
    """
    zip_bytes = bytearray(Path(zip_file_path).read_bytes())
    bash_code = Path(bash_file_path).read_bytes()

    if obfuscate:
        bash_code = obfuscate_payload(bash_code, get_extension(bash_file_path))

    EOCD_SIGNATURE = b"PK\x05\x06"
    MAX_EOCD_SEARCH = 65536

    if verbose:
        print("[*] Searching for EOCD signature in ZIP file...")

    start_search = max(0, len(zip_bytes) - MAX_EOCD_SEARCH)
    eocd_offset = zip_bytes.rfind(EOCD_SIGNATURE, start_search)

    if eocd_offset == -1:
        raise ValueError("[ERROR]: End of Central Directory (EOCD) not found. Invalid ZIP file.")

    # Extract original sizes and offsets from EOCD
    num_records = struct.unpack_from("<H", zip_bytes, eocd_offset + 10)[0]
    cd_size = struct.unpack_from("<I", zip_bytes, eocd_offset + 12)[0]
    cd_offset = struct.unpack_from("<I", zip_bytes, eocd_offset + 16)[0]

    HEREDOC_MARKER = b"zipcomment"

    # 1. Start prefix (opens heredoc)
    start_prefix = b"#!/bin/bash\n: <<'" + HEREDOC_MARKER + b"'\n"

    # 2. Gap block (closes first heredoc, runs bash, opens second heredoc)
    # This will be placed right AFTER the compressed files, BEFORE the Central Directory
    gap_block = (
        b"\n" + HEREDOC_MARKER + b"\n" +
        bash_code +
        b"\nexit 0\n: <<'" + HEREDOC_MARKER + b"'\n"
    )

    # 3. End suffix (closes second heredoc as ZIP comment)
    end_suffix = b"\n" + HEREDOC_MARKER + b"\n"

    # We need two different shifts to keep the structure intact
    shift_lfh = len(start_prefix)
    shift_cd = len(start_prefix) + len(gap_block)

    if verbose:
        print(f"[*] Shifting Local File pointers by {shift_lfh} bytes...")
        print(f"[*] Shifting Central Directory pointer by {shift_cd} bytes...")

    # Update offsets inside the Central Directory (LFH pointers)
    current_offset = cd_offset
    for _ in range(num_records):
        if zip_bytes[current_offset : current_offset + 4] != b"PK\x01\x02":
            raise ValueError("[ERROR]: Corrupted Central Directory structure.")
        
        # Read and update Local File Header offset
        old_lfh = struct.unpack_from("<I", zip_bytes, current_offset + 42)[0]
        struct.pack_into("<I", zip_bytes, current_offset + 42, old_lfh + shift_lfh)
        
        # Move to next record in the Central Directory
        filename_len = struct.unpack_from("<H", zip_bytes, current_offset + 28)[0]
        extra_len = struct.unpack_from("<H", zip_bytes, current_offset + 30)[0]
        comment_len = struct.unpack_from("<H", zip_bytes, current_offset + 32)[0]
        current_offset += 46 + filename_len + extra_len + comment_len

    # Update Central Directory offset inside the EOCD
    struct.pack_into("<I", zip_bytes, eocd_offset + 16, cd_offset + shift_cd)

    # Update ZIP comment length inside the EOCD
    new_comment_len = len(end_suffix)
    struct.pack_into("<H", zip_bytes, eocd_offset + 20, new_comment_len)

    if verbose:
        print("[*] Assembling final polyglot archive...")

    # Assemble final binary layout
    # zip_bytes[:cd_offset] contains the LFHs and File Data
    # zip_bytes[cd_offset:eocd_offset] contains the Central Directory Headers
    polyglot_bytes = (
        bytearray(start_prefix) +
        zip_bytes[:cd_offset] +
        bytearray(gap_block) +
        zip_bytes[cd_offset : eocd_offset] +
        zip_bytes[eocd_offset : eocd_offset + 22] +
        bytearray(end_suffix)
    )

    Path(output_file_path).write_bytes(polyglot_bytes)

    if verbose:
        print(f"[+] Polyglot file written successfully to: {output_file_path}")






def structural_ensambling_php_pre_append( zip_file_path: str, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):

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
    
    # Add opening label only if it is not present
    if not payload_data.startswith(b"<?php"):
        payload_data = b"<?php\n" + payload_data

    # Load the ZIP file
    with open(zip_file_path, "rb") as zip_f:
        if verbose:
            print("Reading ZIP file...")
        zip_data = bytearray(zip_f.read())


    payload_data += b'''\n__halt_compiler();\n'''

    # Calculate the complete code block and its exact size
    offset_shift = len(payload_data)

    # Correct the ZIP offsets
    if verbose:
        print(f"Recalculating ZIP offsets (+{offset_shift} bytes)...") 
    try:
        adjusted_zip_data = active_manipulation(zip_data, offset_shift)
    except Exception as e:
        print(e)

    # 3. Merge the Bash code with the corrected ZIP structure
    if verbose:
        print("Creating polyglot file...")
    polyglot_data = payload_data + adjusted_zip_data
    # Save the final file
    Path(output_file_path).write_bytes(polyglot_data)



    if not structural_validation(output_file_path, '.php', verbose=False, silent=True):
        # If it's not a pure PHP file (for example, if it contains HTML), this will fix it.
        payload_data += b'''\n<?php\n__halt_compiler();\n?>\n'''
        offset_shift = len(payload_data)
        try:
            adjusted_zip_data = active_manipulation(zip_data, offset_shift)
        except Exception as e:
            print(e)
    
        os.remove(output_file_path)
        polyglot_data = payload_data + adjusted_zip_data
        Path(output_file_path).write_bytes(polyglot_data)
    
    if verbose:
        print(f"[+] File saved successfully: {output_file_path}")





# Inserts a Bash script at the end of the ZIP file
def structural_ensambling_php_post_append(zip_file_path: str, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):
    zip_bytes = bytearray(Path(zip_file_path).read_bytes())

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

    
    EOCD_SIGNATURE = b"\x50\x4B\x05\x06"  # PK\x05\x06
    MAX_EOCD_SEARCH = 65536  # EOCD can be at most 64 KiB from the end

    if verbose:
        print("Inserting Bash script at the end of the file...")

    # Search for EOCD at the end of the original file
    start_search = max(0, len(zip_bytes) - MAX_EOCD_SEARCH)
    eocd_offset = zip_bytes.rfind(EOCD_SIGNATURE, start_search)

    if eocd_offset == -1:
        raise ValueError("No EOCD found. Not a valid ZIP file.")
    else:
        if verbose:
            print(f"EOCD found at offset {eocd_offset}")

    # Read current ZIP comment size
    comment_length_offset = eocd_offset + 20  # offset of the "ZIP file comment length" field
    old_comment_length = struct.unpack_from("<H", zip_bytes, comment_length_offset)[0]

    # Build new comment (Bash script)
    start_comment = b"""\n<?php\n$str = <<<'zipcomment'\n"""
    end_comment = b"""\nzipcomment;\n"""
    
    payload_code = end_comment + payload_data 

    new_comment_length = len(payload_code)

    # Recalculate the offsets of the structure while the original file is intact
    zip_bytes = active_manipulation(zip_bytes, len(start_comment))
 
    # Finally, concatenate the parts (The header at the beginning and the comment at the end)
    polyglot_bytes = bytearray(start_comment) + zip_bytes[:eocd_offset + 22] + bytearray(payload_code)

    # Save the resulting file
    Path(output_file_path).write_bytes(polyglot_bytes)



# insert bash script as a comment in the first file compressed of the ZIP
def structural_ensambling_php_comment_insertion(zip_file_path: str, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):

    # Load the ZIP file
    zip_bytes = bytearray(Path(zip_file_path).read_bytes())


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
    
    # Add opening label only if it is not present
    if not payload_data.startswith(b"<?php"):
        payload_data = b"<?php\n" + payload_data
    if  payload_data.startswith(b"<?php"):
        payload_data = payload_data[5:len(payload_data)].strip()

    EOCD_SIGNATURE = b"\x50\x4B\x05\x06"
    MAX_EOCD_SEARCH = 65536

    if verbose:
        print("[*] Inserting Bash script as comment in the first file of the ZIP...")

    # 1. Search for the End of Central Directory (EOCD)
    start_search = max(0, len(zip_bytes) - MAX_EOCD_SEARCH)
    eocd_offset = zip_bytes.rfind(EOCD_SIGNATURE, start_search)

    if eocd_offset == -1:
        raise ValueError("[ERROR]: EOCD not found. Invalid ZIP file.")
    
    cd_size = struct.unpack_from("<I", zip_bytes, eocd_offset + 12)[0]
    cd_offset = struct.unpack_from("<I", zip_bytes, eocd_offset + 16)[0]

    if zip_bytes[cd_offset : cd_offset + 4] != b"PK\x01\x02":
        raise ValueError("[ERROR]: The first record of the Central Directory is corrupt or does not exist.")

    filename_len = struct.unpack_from("<H", zip_bytes, cd_offset + 28)[0]
    extra_len = struct.unpack_from("<H", zip_bytes, cd_offset + 30)[0]
    old_comment_len = struct.unpack_from("<H", zip_bytes, cd_offset + 32)[0]
    cd_comment_start = cd_offset + 46 + filename_len + extra_len

    
    # This goes at byte 0 of the final file
    start_comment = b"""\n<?php\n$str = <<<'zipcomment'\n"""
    
    # This goes inside the ZIP file's comment
    comment_code = b'''\nzipcomment;\n''' + payload_data + b'''\n__halt_compiler();\n'''

    new_comment_length = len(comment_code)
    if new_comment_length > 0xFFFF:
        raise ValueError(f"[ERROR]: The script is too large ({new_comment_length} bytes). The maximum in a ZIP file is 65535 bytes.")
    if verbose:
        print(f"  [+] Previous comment size: {old_comment_len} | New: {new_comment_length}")

    # 5. ADJUST GLOBAL OFFSETS
    zip_bytes = active_manipulation(zip_bytes, len(start_comment))
    zip_bytes_copy = zip_bytes.copy()
    
    struct.pack_into("<H", zip_bytes, cd_offset + 32, new_comment_length)
    size_diff = new_comment_length - old_comment_len
    new_cd_size = cd_size + size_diff
    struct.pack_into("<I", zip_bytes, eocd_offset + 12, new_cd_size)

    # 7. ensamblate the polyglot file: Bash header + ZIP up to the comment + Our Bash script + Rest of the ZIP
    polyglot_bytes = (
        start_comment + 
        zip_bytes[:cd_comment_start] + 
        comment_code + 
        zip_bytes[cd_comment_start + old_comment_len:]
    )

    # save the  polyglot file
    Path(output_file_path).write_bytes(polyglot_bytes)
    # return
    if not structural_validation(output_file_path, '.php', verbose=False, silent=True):
        os.remove(output_file_path)
        # If it's not a pure PHP file (for example, if it contains HTML), this will fix it.
        comment_code += b'''\n<?php\n__halt_compiler();\n?>\n'''

        new_comment_length = len(comment_code)
        if new_comment_length > 0xFFFF:
            raise ValueError(f"[ERROR]: The script is too large ({new_comment_length} bytes). The maximum in a ZIP file is 65535 bytes.")
        if verbose:
            print(f"  [+] Previous comment size: {old_comment_len} | New: {new_comment_length}")

        # 5. ADJUST GLOBAL OFFSETS
        zip_bytes = active_manipulation(zip_bytes_copy, len(start_comment))
        # zip_bytes_copy = zip_bytes.copy()
        
        struct.pack_into("<H", zip_bytes, cd_offset + 32, new_comment_length)
        size_diff = new_comment_length - old_comment_len
        new_cd_size = cd_size + size_diff
        struct.pack_into("<I", zip_bytes, eocd_offset + 12, new_cd_size)

        # 7. ensamblate the polyglot file: Bash header + ZIP up to the comment + Our Bash script + Rest of the ZIP
        polyglot_bytes = (
            start_comment + 
            zip_bytes[:cd_comment_start] + 
            comment_code + 
            zip_bytes[cd_comment_start + old_comment_len:]
        )

        # save the  polyglot file
        Path(output_file_path).write_bytes(polyglot_bytes)

       
    if verbose:
        print(f"[+] Polyglot generated successfully: {output_file_path}")







def structural_ensambling_php_offset_manipulation(zip_file_path: str, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):
    """
    Creates a valid ZIP/php polyglot by placing the php payload between
    the Local Files and the Central Directory. This maintains the EOCD distance
    calculation that strict parsers like 'unzip' and '7z' rely on.
    """
    zip_bytes = bytearray(Path(zip_file_path).read_bytes())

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
    
    # Add opening label only if it is not present
    if not payload_data.startswith(b"<?php"):
        payload_data = b"<?php\n" + payload_data
    if  payload_data.startswith(b"<?php"):
        payload_data = payload_data[5:len(payload_data)].strip()


    EOCD_SIGNATURE = b"PK\x05\x06"
    MAX_EOCD_SEARCH = 65536

    if verbose:
        print("[*] Searching for EOCD signature in ZIP file...")

    start_search = max(0, len(zip_bytes) - MAX_EOCD_SEARCH)
    eocd_offset = zip_bytes.rfind(EOCD_SIGNATURE, start_search)

    if eocd_offset == -1:
        raise ValueError("[ERROR]: End of Central Directory (EOCD) not found. Invalid ZIP file.")

    # Extract original sizes and offsets from EOCD
    num_records = struct.unpack_from("<H", zip_bytes, eocd_offset + 10)[0]
    cd_size = struct.unpack_from("<I", zip_bytes, eocd_offset + 12)[0]
    cd_offset = struct.unpack_from("<I", zip_bytes, eocd_offset + 16)[0]

    

    # 1. Start prefix (opens heredoc)
    start_prefix =  b"""\n<?php\n$str = <<<'zipcomment'\n"""

    # 2. Gap block
    # This will be placed right AFTER the compressed files, BEFORE the Central Directory
    gap_block = b'''\nzipcomment;\n''' + payload_data + b'''\n__halt_compiler();\n'''

    # 3. End suffix (closes second heredoc as ZIP comment)
    end_suffix = b""

    # We need two different shifts to keep the structure intact
    shift_lfh = len(start_prefix)
    shift_cd = len(start_prefix) + len(gap_block)

    if verbose:
        print(f"[*] Shifting Local File pointers by {shift_lfh} bytes...")
        print(f"[*] Shifting Central Directory pointer by {shift_cd} bytes...")

    # Update offsets inside the Central Directory (LFH pointers)
    current_offset = cd_offset
    for _ in range(num_records):
        if zip_bytes[current_offset : current_offset + 4] != b"PK\x01\x02":
            raise ValueError("[ERROR]: Corrupted Central Directory structure.")
        
        # Read and update Local File Header offset
        old_lfh = struct.unpack_from("<I", zip_bytes, current_offset + 42)[0]
        struct.pack_into("<I", zip_bytes, current_offset + 42, old_lfh + shift_lfh)
        
        # Move to next record in the Central Directory
        filename_len = struct.unpack_from("<H", zip_bytes, current_offset + 28)[0]
        extra_len = struct.unpack_from("<H", zip_bytes, current_offset + 30)[0]
        comment_len = struct.unpack_from("<H", zip_bytes, current_offset + 32)[0]
        current_offset += 46 + filename_len + extra_len + comment_len

    # Update Central Directory offset inside the EOCD
    copy_zip_bytes = zip_bytes.copy()
    struct.pack_into("<I", zip_bytes, eocd_offset + 16, cd_offset + shift_cd)

    # Update ZIP comment length inside the EOCD
    new_comment_len = len(end_suffix)
    struct.pack_into("<H", zip_bytes, eocd_offset + 20, new_comment_len)

    if verbose:
        print("[*] Assembling final polyglot archive...")

    polyglot_bytes = (
        bytearray(start_prefix) +
        zip_bytes[:cd_offset] +
        bytearray(gap_block) +
        zip_bytes[cd_offset : eocd_offset] +
        zip_bytes[eocd_offset : eocd_offset + 22] +
        bytearray(end_suffix)
    )

    Path(output_file_path).write_bytes(polyglot_bytes)



    if not structural_validation(output_file_path, '.php', verbose=False, silent=True):
        os.remove(output_file_path)
        # If it's not a pure PHP file (for example, if it contains HTML), this will fix it.
        comment_code += b'''\n<?php\n__halt_compiler();\n?>\n'''

        gap_block = b'''\nzipcomment;\n''' + payload_data + b'''\n__halt_compiler();\n''' +b'''\n<?php\n__halt_compiler();\n?>\n'''
          
        shift_cd = len(start_prefix) + len(gap_block)
        # copy_zip_bytes = zip_bytes.copy()
        struct.pack_into("<I", copy_zip_bytes, eocd_offset + 16, cd_offset + shift_cd)

        # Update ZIP comment length inside the EOCD
        new_comment_len = len(end_suffix)
        struct.pack_into("<H", copy_zip_bytes, eocd_offset + 20, new_comment_len)

        if verbose:
            print("[*] Assembling final polyglot archive...")

        polyglot_bytes = (
            bytearray(start_prefix) +
            copy_zip_bytes[:cd_offset] +
            bytearray(gap_block) +
            copy_zip_bytes[cd_offset : eocd_offset] +
            copy_zip_bytes[eocd_offset : eocd_offset + 22] +
            bytearray(end_suffix)
        )

        Path(output_file_path).write_bytes(polyglot_bytes)
  
    if verbose:
        print(f"[+] Polyglot generated successfully: {output_file_path}")


















def is_valid_zip(zip_file_path: str) -> bool:
    """
    Verify if a file exists, has a valid ZIP structure, and does not contain corrupted internal files.
    """
  
    # 1. Fast header/signature check
    if not zipfile.is_zipfile(zip_file_path):
        print(f"[WARNING]: '{zip_file_path}' does not have a valid ZIP file format.")
        return False

    # 2. Deep integrity verification (checks CRC32 checksums and internal file structure)
    try:
        with zipfile.ZipFile(zip_file_path, 'r') as zf:
            bad_file = zf.testzip()
            if bad_file is not None:
                print(f"[WARNING]: The ZIP is corrupt. Damaged file detected: {bad_file}")
                return False
                
        return True

    except zipfile.BadZipFile:
        print(f"[WARNING]: '{zip_file_path}' is corrupted or not a valid ZIP file.")
        return False
    except Exception as e:
        print(f"[ERROR]: Error occurred while analyzing the file: {e}")
        return False





def format_parsing(zip_file_path: str, payload_file_path: str, polyglot_type: str, verbose: bool = False):
    polyglot_type = polyglot_type.lower()
        
    if get_extension(zip_file_path) != '.zip':
        print("[ERROR]: Invalid ZIP file type. The input file must have a .zip extension.")
        return False
    elif get_extension(payload_file_path) not in valid_payload_extensions:
        print(f"[ERROR]: Invalid payload file type. Must be one of the following: {', '.join(valid_payload_extensions)}")
        return False
    elif polyglot_type not in valid_polyglot_types and polyglot_type != 'original':
        print(f"[ERROR]: Invalid polyglot type. Must be one of the following: {', '.join(valid_polyglot_types)}.")
        return False
    elif not is_valid_zip(zip_file_path):
        print("[ERROR]: The ZIP file is not valid or is corrupted.")
        return False

    else:
        if verbose:
            print(f"[*] Format parsing successful. ZIP: {zip_file_path}, Payload: {payload_file_path}, Polyglot type: {polyglot_type}")
        return True







# Only checks the syntax of the ZIP polyglot without executing it (to avoid running potentially malicious code during validation)
def structural_validation(output_file_path: str, payload_extension: str, verbose: bool = False, silent: bool = False):
    if not os.path.isfile(output_file_path):
        print(f"[ERROR]: Output file {output_file_path} not found.")
        return False
    
    # Basic validation to check if the output file has the expected structure based on the payload type
    with open(output_file_path, 'rb') as f:
        polyglot_data = f.read()

    if verbose and not silent:
        print(f"\nStarting structural validation for {output_file_path} with payload type {payload_extension} ...")

    try:
        resultado = subprocess.run(
            ["zip", "-T", output_file_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        
        result = resultado.returncode == 0
        if not result or not is_valid_zip(output_file_path):
            print("[WARNING]: Structural validation failed for ZIP file.")
            return False
        elif verbose and not silent:
            print("Structural validation passed for ZIP file.")

    except FileNotFoundError:
        print("[WARNING]: 'zip' not found. Is the zip utility installed and added to PATH?")
        return False
    except Exception as e:
        print(f"[WARNING]: Error during ZIP validation: {e}")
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
                print("Structural validation passed for ZIP/bash payload.")
            return True
        except Exception:
            print("[WARNING]: Structural validation failed for bash script payload.")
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









def merge_zip(zip_file_path: str, payload_file_path: str, output_file_path: str, polyglot_type: str, verbose: bool = False, obfuscate: bool = False):
    if not format_parsing(zip_file_path, payload_file_path, polyglot_type, verbose):
        sys.exit(1)

    if get_extension(payload_file_path) == '.sh':
        match polyglot_type.lower():
            case 'pre-append':
                structural_ensambling_bash_pre_append(zip_file_path, payload_file_path, output_file_path, verbose, obfuscate)
            case 'comment-insertion':
                structural_ensambling_bash_comment_insertion(zip_file_path, payload_file_path, output_file_path, verbose, obfuscate)
            case 'post-append':
                structural_ensambling_bash_post_append(zip_file_path, payload_file_path, output_file_path, verbose, obfuscate)
            case 'offset-manipulation':
                structural_ensambling_bash_offset_manipulation(zip_file_path, payload_file_path, output_file_path, verbose, obfuscate)
            case 'original':
                print("Using original polyglot type.")
                code = Path(payload_file_path).read_bytes()

                if obfuscate:
                    code = obfuscate_payload(code, get_extension(payload_file_path))

                Path(output_file_path).write_bytes(code)
                return
            case _:
                print(f"[ERROR]: Invalid polyglot type: {polyglot_type}. Must be one of: {', '.join(valid_polyglot_types)}.")
                sys.exit(1)

    elif get_extension(payload_file_path) == '.php':
        match polyglot_type.lower():
            case 'pre-append':
                structural_ensambling_php_pre_append(zip_file_path, payload_file_path, output_file_path, verbose, obfuscate)
            case 'comment-insertion':
                structural_ensambling_php_comment_insertion(zip_file_path, payload_file_path, output_file_path, verbose, obfuscate)
            case 'post-append':
                structural_ensambling_php_post_append(zip_file_path, payload_file_path, output_file_path, verbose, obfuscate)
            case 'offset-manipulation':
                structural_ensambling_php_offset_manipulation(zip_file_path, payload_file_path, output_file_path, verbose, obfuscate)
            case 'original':
                print("Using original polyglot type.")
                code = Path(payload_file_path).read_bytes()

                if obfuscate:
                    code = obfuscate_payload(code, get_extension(payload_file_path))

                Path(output_file_path).write_bytes(code)
                return
            case _:
                print(f"[ERROR]: Invalid polyglot type: {polyglot_type}. Must be one of: {', '.join(valid_polyglot_types)}.")
                sys.exit(1)



    valid_polyglot = structural_validation(output_file_path, get_extension(payload_file_path), verbose)
    
    if valid_polyglot:
        print(f"{output_file_path} is a valid polyglot PDF/{get_extension(payload_file_path)[1:]} file.")
    else:
        print(f"[WARNING] {output_file_path} is a polyglot PDF/{get_extension(payload_file_path)[1:]} file but failed structural validation. It may not work correctly in all viewers or environments.")
    

