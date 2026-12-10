import os
import re



import pypdf as pypdf
import ast
import subprocess
import logging
from pathlib import Path


from obfuscation_techniques import obfuscate_payload

valid_payload_extensions = ['.js', '.php', '.py', '.sh']
valid_polyglot_types =  ['pre-append', 'offset-manipulation', 'post-append']


# return the file extension in lowercase, including the dot (e.g., '.pdf', '.py')
def get_extension(path: str) -> str:
    return os.path.splitext(path)[1].lower()

# format_parsing
# structural_ensambling
#   pre-append
#   offset-manipulation
#   post-append
# active_manipulation
# structural_validation


# Analyze the PDF structure and the payload file to determine if they are suitable for the specified polyglot type, and extract necessary information for the merging process.
def format_parsing(pdf_file_path: str, payload_file_path: str, polyglot_type: str, verbose: bool = False):
    polyglot_type = polyglot_type.lower()
    
    if get_extension(pdf_file_path) != '.pdf':
        print("[ERROR]: Invalid PDF file type. The input file must have a .pdf extension.")
        return False
    elif get_extension(payload_file_path) not in valid_payload_extensions:
        print(f"[ERROR]: Invalid payload file type. Must be one of the following: {', '.join(valid_payload_extensions)}.")
        return False
    
    if verbose:
        print(f"PDF file: {pdf_file_path}")
        print(f"Payload file: {payload_file_path}")
        print(f"Polyglot type: {polyglot_type}")
    matches = False
    pdf_data = None

    # if polyglot_type == 'pre-append' and os.path.getsize(payload_file_path) > 1000:
    #     print("[WARNING]: The payload file is too large for pre-append polyglot, In some viewers the PDF content may not be rendered. Consider using other polyglot types for larger payloads.")


    if payload_file_path.endswith('.py'):
        with open(payload_file_path, 'rb') as pdf_f:
            pdf_data = pdf_f.read()
            if b'\x00' in pdf_data:
                print("[WARNING]: The PDF file has a null byte, so the Python code may not work. Please try another PDF.")
            elif verbose:
                print("No null byte found in the PDF file, continuing with the process.")
    

    if polyglot_type == 'offset-manipulation':            
        # Search for a suitable point between PDF objects
        with open(pdf_file_path, 'rb') as pdf_f:
            pdf_data = pdf_f.read()
            #matches = list(re.finditer(rb'\nendobj[\r]?\n', pdf_data))
            pattern = rb'(?<![a-zA-Z0-9])endobj(?![a-zA-Z0-9])'
            matches = list(re.finditer(pattern, pdf_data))
            # matches = list(re.finditer(rb'\nendobj\r?\n', pdf_data))
            return bool(matches)    # Return True if matches found
            
    else:
        return True
    




def structural_ensambling(pdf_file_path: str, payload_file_path: str, output_file_path: str, polyglot_type: str, verbose: bool = False, obfuscate: bool = False):

    with open(pdf_file_path, 'rb') as pdf_f:
        pdf_data = pdf_f.read()
        
    if polyglot_type == 'pre-append':
        structural_ensambling_pre_append(pdf_data, payload_file_path, output_file_path, obfuscate)

    # it's necessary to create a space in the PDF before assembling the final polyglot,
    #  since we need to divide the PDF into two parts for the offset-manipulation method,
    #  and this division is based on the structure of the PDF itself (specifically, the positions of the objects in the PDF).
    elif polyglot_type == 'offset-manipulation':
        #matches = list(re.finditer(rb'\nendobj[\r]?\n', pdf_data))
        pattern = rb'(?<![a-zA-Z0-9])endobj(?![a-zA-Z0-9])'
        matches = list(re.finditer(pattern, pdf_data))

        # Middle point between PDF objects for insertion
        insert_pos = matches[len(matches) // 2].end()

        # Divide the PDF into two parts:
        pdf_part1 = pdf_data[:insert_pos]
        pdf_part2 = pdf_data[insert_pos:]


        structural_ensambling_offset_manipulation(pdf_part1, pdf_part2, payload_file_path, output_file_path, verbose, obfuscate, insert_pos)

    
    elif polyglot_type == 'post-append':
        structural_ensambling_post_append(pdf_data, payload_file_path, output_file_path, verbose, obfuscate)





# Append the payload before the PDF
def structural_ensambling_pre_append(pdf_data: bytes, payload_file_path: str, output_file_path: str, obfuscate: bool = False):

    with open(payload_file_path, 'rb') as payload_f:
        payload_data = payload_f.read()

    if obfuscate:
        payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))

    with open(output_file_path, 'wb') as output_f:

        if get_extension(payload_file_path) == '.sh':
            output_f.write(payload_data) 
        
            # PDF is enclosed in a multi-line comment    
            comment_word = "comment_to_ignore_pdf_content"
            output_f.write(f"\n: << '{comment_word}'\n".encode("utf-8"))
            output_f.write(pdf_data)
            output_f.write(f"\n{comment_word}\n".encode("utf-8"))

        elif get_extension(payload_file_path) == '.rb':
            output_f.write(payload_data)  
            output_f.write("\n=begin\n".encode())
            output_f.write(pdf_data)
            output_f.write("\n=end\n".encode())
        
        elif get_extension(payload_file_path) == '.py':
            encoding = '''# coding: iso-8859-1 -*-'''
            output_f.write(encoding.encode("iso-8859-1"))
            output_f.write(b'\n')
            output_f.write(payload_data)
            output_f.write(b'\nr"""\n')
            output_f.write(pdf_data)
            output_f.write(b'"""\n')


        elif get_extension(payload_file_path) == '.js':
            output_f.write(payload_data)
            output_f.write(b'\n/*\n')
            output_f.write(pdf_data)
            output_f.write(b'*/\n')

        elif get_extension(payload_file_path) == '.php':
            with open(payload_file_path, 'r') as payload_f:
                    payload_data = payload_f.read()
            
            # 1. Remove declare(strict_types=1); because it breaks the Polyglot
            payload_data = re.sub(r'declare\s*\(\s*strict_types\s*=\s*[01]\s*\)\s*;', '', payload_data, flags=re.IGNORECASE)

            # 2. Remove closing tag if it exists
            if payload_data.endswith("?>"):
                payload_data = payload_data[:-2].strip()

            # 3. Add opening label only if it is not present
            if not payload_data.startswith("<?php"):
                payload_data = "<?php\n" + payload_data

            if obfuscate:
                payload_data = obfuscate_payload(payload_data, '.php')
            else:
                payload_data = payload_data.encode("utf-8")

            output_f.write(payload_data)
            output_f.write(b"\n__halt_compiler();\n")   # stops execution before reading the rest of the file
            output_f.write(pdf_data)
            output_f.write(b'*/\n')



# create a space in the middle of the PDF to insert the payload there
def structural_ensambling_offset_manipulation(pdf_part1: bytes, pdf_part2: bytes, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False, insert_pos = None):
        
    with open(payload_file_path, 'rb') as payload_f:
        payload_data = payload_f.read()

    if obfuscate:
        payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))


    if verbose:
        print(f"Inserting script at position {insert_pos} in the PDF file.")

    if get_extension(payload_file_path) == '.sh':

        if verbose:
            print(f"Inserting shell script at position {insert_pos} in the PDF file.")
        
        comment_word = "comment_to_ignore_pdf_content"
        
        # The first part of the PDF is enclosed in a multi-line comment
        bash_payload = f": << '{comment_word}'\n".encode("utf-8")
        bash_payload += pdf_part1
        bash_payload += f"\n{comment_word}\n".encode("utf-8")

        bash_payload += payload_data  # Add the Bash script as bytes
        
        bash_payload += f"\n: << '{comment_word}'\n".encode("utf-8")
        bash_payload += pdf_part2
        bash_payload += f"\n{comment_word}\n".encode("utf-8")
        
        with open(output_file_path, "wb") as f:
            f.write(bash_payload)


    # Ruby payload
    elif get_extension(payload_file_path) == '.rb':

        shebang = b""
        encoding_line = b""

        # Split by lines only to analyze headers
        lines = payload_data.split(b"\n")

        idx = 0

        # 1) Ruby scrpts may start with a shebang, if it exists we want to preserve it at the very top of the file.
        if lines and lines[0].startswith(b"#!"):
            shebang = lines[0] + b"\n"
            idx = 1

        # 2) Look for an optional encoding line
        encoding_patterns = [
            b"# encoding:",
            b"# -*- coding:",
            b"# coding:",
        ]
        # extract encoding line if it exists, we want to preserve it right after the shebang
        if idx < len(lines):
            line = lines[idx].lower()
            if any(pat in line for pat in encoding_patterns):
                encoding_line = lines[idx] + b"\n"
                idx += 1

        # rest of script after shebang + encoding
        rest_of_script = b"\n".join(lines[idx:]) + b"\n"

        ruby_payload = b""

        ruby_payload += shebang
        ruby_payload += encoding_line
        
        ruby_payload += b"=begin\n"
        ruby_payload += pdf_part1
        ruby_payload += b"\n=end\n"

        ruby_payload += rest_of_script
        ruby_payload += b"\n"

        ruby_payload  += b"\n=begin\n"
        ruby_payload += pdf_part2
        ruby_payload += b"\n=end\n"

        # Ensamblate final PDF with Ruby code embedded
        with open(output_file_path, "wb") as f:
            f.write(ruby_payload)

    # Python payload
    elif get_extension(payload_file_path) == '.py':    
        # this is more complex because we need to ensure the encoding is correct and that the PDF content is properly encapsulated in a way that doesn't break the Python syntax
        encoding = "# coding: iso-8859-1 -*-\n"

        # The PDF is completely encapsulated inside a raw string
        python_payload  = encoding.encode("iso-8859-1")
        python_payload += b"r\"\"\"\n"
        python_payload += pdf_part1
        python_payload += b"\n\"\"\"\n"

        # Python code from the payload file
        # python_payload += str(payload_data).encode("iso-8859-1")
        python_payload += payload_data
        python_payload += b"\n"

        python_payload += b"\nr\"\"\"\n"
        python_payload += pdf_part2
        python_payload += b"\n\"\"\"\n"

        # Ensamblate final PDF with Python code embedded
        with open(output_file_path, "wb") as f:
            f.write(python_payload)


    elif get_extension(payload_file_path) == '.js':

        js_payload = b"/*\n"
        js_payload += pdf_part1
        js_payload += b"\n*/\n"

        js_payload += payload_data
        js_payload += b"\n/*\n"
        js_payload += pdf_part2
        js_payload += b"\n*/\n"

        # Ensamblate final PDF with JavaScript code embedded
        with open(output_file_path, "wb") as f:
            f.write(js_payload)




    elif get_extension(payload_file_path) == '.php':
        with open(payload_file_path, 'r') as payload_f:
            payload_data = payload_f.read()
        
        # Remove declare(strict_types=1); because it breaks the Polyglot
        payload_data = re.sub(r'declare\s*\(\s*strict_types\s*=\s*[01]\s*\)\s*;', '', payload_data, flags=re.IGNORECASE)

        if obfuscate:
            payload_data = obfuscate_payload(payload_data, '.php')
        else:
            payload_data = payload_data.encode("utf-8")

        # Remove closing tag if it exists
        if payload_data.endswith(b"?>"):
            payload_data = payload_data[:-2].strip()

        # Remove opening label if it is present
        if  payload_data.startswith(b"<?php"):
            payload_data = payload_data[5:len(payload_data)].strip()

        comment_word = "comment_to_ignore_pdf_content"
        
        # The first part of the PDF is enclosed in a multi-line comment
        php_payload =  b"<?php\n"
        php_payload += f"$str = <<<'{comment_word}'\n".encode("utf-8")
        php_payload += pdf_part1
        php_payload += f"\n{comment_word};\n".encode("utf-8")

        php_payload += payload_data # Add script as bytes
        
        php_payload += b"\n__halt_compiler();\n"
        php_payload += pdf_part2
        
        with open(output_file_path, "wb") as output_f:
            output_f.write(php_payload)




# Append the payload at the end of the PDF
def structural_ensambling_post_append(pdf_data: bytes, payload_file_path: str, output_file_path: str, verbose: bool = False, obfuscate: bool = False):

    with open(payload_file_path, 'rb') as payload_f:
        payload_data = payload_f.read()

    if obfuscate:
        payload_data = obfuscate_payload(payload_data, get_extension(payload_file_path))

    if get_extension(payload_file_path) == '.sh':
        # extract shebang if it exists to preserve it at the top of the file,
        # otherwise the script may not be recognized as a valid shell script by some environments

        with open(output_file_path, 'wb') as output_f:
            comment_word = "comment_to_ignore_pdf_content"
            output_f.write(f": << '{comment_word}'\n".encode())
            output_f.write(pdf_data)
            output_f.write(f"\n{comment_word}\n".encode())
            output_f.write(payload_data)
            output_f.write(b"\nexit\n")

    elif get_extension(payload_file_path) == '.rb':

        with open(output_file_path, 'wb') as output_f:

            shebang = b""
            encoding_line = b""

            lines = payload_data.split(b"\n")

            idx = 0

            if lines and lines[0].startswith(b"#!"):
                shebang = lines[0] + b"\n"
                idx = 1

            encoding_patterns = [
                b"# encoding:",
                b"# -*- coding:",
                b"# coding:",
            ]

            if idx < len(lines):
                line = lines[idx].lower()
                if any(pat in line for pat in encoding_patterns):
                    encoding_line = lines[idx] + b"\n"
                    idx += 1

            rest_of_script = b"\n".join(lines[idx:]) + b"\n"

            # Payload Ruby:
            ruby_headers = b""

            # Prepend shebang + encoding if exists
            ruby_headers += shebang
            ruby_headers += encoding_line
    
            output_f.write(ruby_headers)
            output_f.write("\n=begin\n".encode())
            output_f.write(pdf_data)
            output_f.write("\n=end\n".encode())
            output_f.write(rest_of_script)

    elif get_extension(payload_file_path) == '.py':
        with open(output_file_path, 'wb') as output_f:
            encoding = '''# coding: iso-8859-1 -*-'''
            output_f.write(encoding.encode("iso-8859-1"))
            output_f.write(b'\nr"""\n')
            output_f.write(pdf_data)
            output_f.write(b'"""\n')
            output_f.write(payload_data)



    if get_extension(payload_file_path) == '.js':

        with open(output_file_path, 'wb') as output_f:
            output_f.write("/*\n".encode())
            output_f.write(pdf_data)
            output_f.write("\n*/\n".encode())
            output_f.write(payload_data)



    elif get_extension(payload_file_path) == '.php':
        with open(payload_file_path, 'r') as payload_f:
            payload_data = payload_f.read()
        
        #  Remove declare(strict_types=1); because it breaks the Polyglot
        payload_data = re.sub(r'declare\s*\(\s*strict_types\s*=\s*[01]\s*\)\s*;', '', payload_data, flags=re.IGNORECASE)

        if obfuscate:
            payload_data = obfuscate_payload(payload_data, '.php')
        else:
            payload_data = payload_data.encode("utf-8")

        # Remove closing tag
        if payload_data.endswith(b"?>"):
            payload_data = payload_data[:-2].strip()

        # Remove opening label
        if  payload_data.startswith(b"<?php"):
            payload_data = payload_data[5:len(payload_data)].strip()

        comment_word = "comment_to_ignore_pdf_content"
        
        # The first part of the PDF is enclosed in a multi-line comment
        php_pre_pdf =  f"<?php\n$str = <<<'{comment_word}'\n".encode("utf-8")        
        php_post_pdf = f"\n{comment_word};\n".encode("utf-8")
 
        with open(output_file_path, "wb") as output_f:
            output_f.write(php_pre_pdf)
            output_f.write(pdf_data)
            output_f.write(php_post_pdf)
            output_f.write(payload_data)




def active_manipulation(pdf_file_path: str, output_file_path: str, verbose: bool = False):
    # 1.Reading the original and the polyglot PDF files as binary data
    if not os.path.exists(pdf_file_path) or not os.path.exists(output_file_path):
        print(f"[ERROR]: {pdf_file_path} or {output_file_path} not found.")
        return

    with open(pdf_file_path, 'rb') as f:
        sample_data = f.read()

    with open(output_file_path, 'rb') as f:
        polyglot_data = bytearray(f.read())


    # 2. Extract all objects (X Y obj ... endobj) from the original pdf
    # Use re.DOTALL is crucial for reading line breaks and internal binary bytes
    # '.*?' ensures that it stops at the first 'endobj' it encounters
    obj_pattern = re.compile(rb'(\d+) (\d+) obj.*?endobj', re.DOTALL)
    
    objects_to_find = {}
    for match in obj_pattern.finditer(sample_data):
        obj_id = int(match.group(1))
        obj_content = match.group(0)
        objects_to_find[obj_id] = obj_content
    if verbose:
        print(f"{len(objects_to_find)} objects were extracted for tracing in the original PDF.")

    # 3. Find the new location of those objects in the modified PDF
    new_offsets = {}
    for obj_id, obj_content in objects_to_find.items():
        # find() will return the exact offset where the byte sequence begins
        offset = polyglot_data.find(obj_content)
        if offset != -1:
            new_offsets[obj_id] = offset
        else:
            print(f"[WARNING]: The object {obj_id} was not found in the polyglot file.")


    # 4. Update the xref table in place
    if verbose:
        print("[*] Reconstructing table 'xref'...")
    
    # Find the start of the xref table and the trailer block
    # xref_start = polyglot_data.rfind(b'\nxref\n')
    # if xref_start == -1:
    #     # Some PDFs don't have the preceding line break before 'xref', so we try to find 'xref\n' directly
    #     xref_start = polyglot_data.rfind(b'xref\n')
    # else:
    #     xref_start += 1 # Adjust the index so that it points exactly to the 'x'

    # trailer_pos = polyglot_data.rfind(b'trailer', xref_start)
    
    # if xref_start == -1 or trailer_pos == -1:
    #     print(f"[ERROR]: No classic 'xref' table or 'trailer' was detected. (Possible linearized PDF or with XRefStm) {xref_start} {trailer_pos}")
    #     return
    # 4. Update the xref table in place
    if verbose:
        print("[*] Reconstructing table 'xref'...")

    # Find the last classic xref table, supporting LF, CRLF and CR
    xref_pattern = rb'(?m)(?:^|[\r\n])xref[ \t]*[\r\n]'
    xref_matches = list(re.finditer(xref_pattern, polyglot_data))

    if not xref_matches:
        print("[ERROR]: No classic 'xref' table detected. Possible XRef stream.")
        return

    xref_match = xref_matches[-1]
    xref_start = xref_match.start()

    # Find the corresponding trailer
    trailer_pos = polyglot_data.find(b'trailer', xref_match.end())

    if trailer_pos == -1:
        print(
            f"[ERROR]: No trailer found after xref table. "
            f"xref_start={xref_start}"
        )
        return

    if verbose:
        print(f"[INFO]: XRef table found at offset {xref_start}.")
        print(f"[INFO]: Trailer found at offset {trailer_pos}.")

    # Extract the exact block from the table
    xref_data = polyglot_data[xref_start:trailer_pos].splitlines(keepends=True)
    modified_xref_data = bytearray()
    
    current_obj_id = -1
    
    for line in xref_data:
        if line.startswith(b'xref'):
            modified_xref_data.extend(line)
            continue
            
        parts = line.split()
        
        # If it is the subsection header (e.g., "0 15")
        if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
            current_obj_id = int(parts[0])
            modified_xref_data.extend(line)
            continue
            
        # If it is a table entry (e.g. "0000000015 00000 n \r\n")
        if len(parts) >= 3 and len(parts[0]) == 10:
            if parts[2] == b'n' and current_obj_id in new_offsets:
                # Format the new offset to 10 required digits (PDF Spec)
                new_off_str = f"{new_offsets[current_obj_id]:010d}".encode('ascii')
                new_line = new_off_str + line[10:]
                modified_xref_data.extend(new_line)
            else:
                
                modified_xref_data.extend(line)
            
            current_obj_id += 1
            continue
            
        # Any other line (blank, etc.)
        modified_xref_data.extend(line)

    # Inject the corrected xref block into the modified data
    polyglot_data = polyglot_data[:xref_start] + modified_xref_data + polyglot_data[trailer_pos:]

    # Update the startxref pointer
    # When inserting text before the xref table, its offset also changed.
    startxref_pos = polyglot_data.rfind(b'startxref')
    if startxref_pos != -1:
        # Find the position of the next "%%EOF" 
        eof_pos = polyglot_data.find(b'%%EOF', startxref_pos)
        
        if eof_pos != -1:
            # Calculate the index right after the "%%EOF" keyword (5 bytes)
            end_of_eof = eof_pos + 5
            
            # Save all the extra bytes (payload of your polyglot) that come after
            trailing_data = polyglot_data[end_of_eof:]
            
            # Crate a new section startxref
            # Don't forget that the PDF specification requires a newline after the startxref value,
            #  but we don't add a newline after %%EOF because we want to preserve the original
            #  trailing data as much as possible, which may already contain newlines.
            new_eof_section = b'startxref\n' + str(xref_start).encode('ascii') + b'\n%%EOF'
            
            # 5. Ensamblate the final PDF keeping the trailing data
            polyglot_data = polyglot_data[:startxref_pos] + new_eof_section + trailing_data
        else:
            # In case the PDF is malformed and doesn't have a %%EOF.
            new_eof_section = b'startxref\n' + str(xref_start).encode('ascii') + b'\n%%EOF\n'
            polyglot_data = polyglot_data[:startxref_pos] + new_eof_section

    # Save the final result
    with open(output_file_path, 'wb') as f:
        f.write(polyglot_data)
        




# Only checks the syntax of the PDF polyglot without executing it (to avoid running potentially malicious code during validation)
def structural_validation(output_file_path: str, payload_extension: str, verbose: bool = False):
    if not os.path.isfile(output_file_path):
        print(f"[ERROR] Output file {output_file_path} not found.")
        return False
    
    # Basic validation to check if the output file has the expected structure based on the payload type
    with open(output_file_path, 'rb') as f:
        polyglot_data = f.read()

    if verbose:
        print(f"\nStarting structural validation for {output_file_path} with payload type {payload_extension} ...")
    try:
        logging.getLogger("pypdf").setLevel(logging.ERROR)  # to avoid verbose warnings from pypdf when parsing potentially malformed PDFs
        reader = pypdf.PdfReader(output_file_path)
        _ = len(reader.pages) > 0  # try to access pages to trigger parsing of the PDF structure
    except Exception as e:
        print(f"[WARNING] PyPDF failed to parse the PDF structure: {e}. The PDF may not be rendered correctly in some viewers.")

    if verbose:
        print("PDF structure seems valid based on PyPDF parsing.")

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


    elif payload_extension == '.rb':    
        try:
            # ruby -c checks the syntax of the Ruby script
            resultado = subprocess.run(
                ["ruby", "-c", output_file_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )

            if len(resultado.stderr.decode()) != 0:
                print("[WARNING]: Structural validation failed for ruby script payload.")
                return False
            elif verbose:
                print("Structural validation passed for ruby script payload.")
            return True

        except Exception:
            print("[WARNING]: Structural validation failed for ruby script payload.")
            return False


    elif payload_extension == '.py':
        try:
            ast.parse(polyglot_data.decode("iso-8859-1"))
            if verbose:
                print("Structural validation passed for python script payload.")
            return True
        except Exception:
            print("[WARNING]: Structural validation failed for python script payload.")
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
    else:
        print(f'[WARNING]: payload extension {payload_extension} not recognized.')
        return False



def normalize_pdf(input_path: str, output_path: str, verbose: bool = False):
    if not os.path.isfile(input_path):
        print(f"[ERROR] File not found: {input_path}")
        return False

    try:
        reader = pypdf.PdfReader(input_path, strict=False)

        writer = pypdf.PdfWriter()
        writer.clone_document_from_reader(reader)

        with open(output_path, "wb") as output_file:
            writer.write(output_file)

        # Verify the generated PDF
        check_reader = pypdf.PdfReader(output_path, strict=True)

        if len(check_reader.pages) == 0:
            print("[ERROR] Generated PDF contains no pages.")
            return False

        if verbose:
            print("[INFO] PDF successfully normalized.")
            print(f"[INFO] Pages: {len(check_reader.pages)}")

        return True

    except Exception as e:
        print(f"[ERROR] PDF processing failed: {e}")
        return False

# Function to merge PDF and payload based on the specified polyglot type
def merge_pdf(pdf_file_path: str, payload_file_path: str, output_file_path: str, polyglot_type: str, verbose: bool = False, obfuscate: bool = False):
    polyglot_type = polyglot_type.lower()

    if polyglot_type not in valid_polyglot_types:
        raise ValueError(f"Invalid polyglot type. Must be one of {valid_polyglot_types}. Type {polyglot_type} not recognized.")
    
    correct_format = format_parsing(pdf_file_path, payload_file_path, polyglot_type, verbose)

    normalize_pdf(pdf_file_path, output_file_path, verbose)

    pdf_file_path = output_file_path  # Use the normalized PDF for further processing

    if not correct_format:
        print("[ERROR]: The PDF or payload file format is not correct for the specified polyglot type. Ensure the PDF is valid and the payload is a supported script type.")
        return
    
    
    structural_ensambling(pdf_file_path, payload_file_path,output_file_path, polyglot_type, verbose, obfuscate)
    

    active_manipulation(pdf_file_path, output_file_path, verbose)


    valid_polyglot = structural_validation(output_file_path, get_extension(payload_file_path), verbose)
    if valid_polyglot:
        print(f"{output_file_path} is a valid polyglot PDF/{get_extension(payload_file_path)[1:]} file.")
    else:
        print(f"[WARNING] {output_file_path} is a polyglot PDF/{get_extension(payload_file_path)[1:]} file but failed structural validation. It may not work correctly in all viewers or environments.")



