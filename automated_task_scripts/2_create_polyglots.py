import os
import subprocess
import csv
from pathlib import Path

# Mapping: Carrier file extension -> Allowed parasitic extensions
EXTENSIONS = {
    'bmp': ['js', 'sh', 'php'],
    'jpg': ['php'],
    'pdf': ['js', 'py', 'sh', 'php'],
    'zip': ['sh', 'php'],
}

# Mapping: Carrier file extension -> Supported Polyglot types
POLYGLOT_TYPES = {
    'bmp': ['offset-manipulation', 'post-append', 'partial-overwrite'],
    'jpg': ['comment-insertion'],
    'pdf': ['pre-append', 'offset-manipulation', 'post-append'],
    'zip': ['pre-append', 'post-append', 'offset-manipulation', 'comment-insertion'],
}

# Mapping: Carrier file extension -> Sample file name (Carrier)
CARRIER_FILES = {
    'bmp': 'cat.bmp',
    'jpg': 'dog.jpg',
    'pdf': 'document.pdf',
    'zip': 'compressed.zip',
}

def analyze_output_for_syntax(stdout: str, stderr: str) -> str:
    """Evaluate the script output to determine if there were any errors."""
    output_lower = (stdout + stderr).lower()
    if any(keyword in output_lower for keyword in ["error", "failed", "traceback", "[warning]"]):
        return "Failure"
    return "Success"

def run_command(command: list, writer: csv.writer, payload_name: str, p_type: str, is_obf: bool):
    obf_tag = "YES" if is_obf else "NO"
    cmd_str = ' '.join(command)
    
    print(f"  [>] Generating: Type={p_type} | Obfuscated={obf_tag} | Payload={payload_name}")
    print(f"      Cmd: {cmd_str}")
    
    try:
        # We captured it for analysis, but we'll print it right after.
        result = subprocess.run(command, capture_output=True, text=True)
        
        # Print original output
        if result.stdout:
            print(result.stdout, end="")
        if result.stderr:
            print(result.stderr, end="")
            
        
        print("\n")     # Line break between commands
        
        status = analyze_output_for_syntax(result.stdout, result.stderr)
        
        # We saved the exact command in the CSV file.
        writer.writerow([payload_name, p_type, obf_tag, cmd_str, status])
        
    except Exception as e:
        print(f" [x] Runtime error: {e}\n\n")
        writer.writerow([payload_name, p_type, obf_tag, cmd_str, f"Exception: {e}"])




def generate_polyglots():
    # Base route configuration
    script_dir = Path(__file__).resolve().parent
    base_dir = script_dir.parent
    
    poly_script = base_dir / "poly.py"
    samples_dir = base_dir / "samples"
    
    input_base_dir = base_dir / "malware" / "monoglots" / "plain"
    output_base_dir = base_dir / "malware"
    
    if not poly_script.exists():
        print(f"[-] Error: Script no encontrado -> {poly_script}")
        return

    csv_path = base_dir / "polyglot_generation_results.csv"
    
    # Set to avoid generating the 'original -o' version more than once per payload
    originals_processed = set()
    
    with open(csv_path, mode='w', newline='', encoding='utf-8') as csv_file:
        writer = csv.writer(csv_file)
        writer.writerow(["payload_file", "polyglot_type", "obfuscated", "exact_command", "syntax_check"])
        # Main combinatorial loop
        for carrier_ext, payload_exts in EXTENSIONS.items():
            carrier_file = samples_dir / CARRIER_FILES[carrier_ext]
            
            if not carrier_file.exists():
                print(f"[*] Skipping carrier {carrier_ext}: Sample {carrier_file.name} does not exist.")
                continue

            for p_ext in payload_exts:
                p_ext = p_ext.lstrip('.') # Safety: Remove the dot if present
                input_ext_dir = input_base_dir / p_ext
                
                if not input_ext_dir.exists():
                    continue
                
                print(f"\n[*] Processing combinations: Carrier={carrier_ext.upper()} | Payload={p_ext.upper()}")
                
                for payload_file in input_ext_dir.glob("*"):
                    if not payload_file.is_file():
                        continue
                        
                    # A. Generate the specified polyglot combinations
                    for p_type in POLYGLOT_TYPES[carrier_ext]:
                        
                        # -- Variant 1: PLAIN (Without -o) --
                        out_dir_plain = output_base_dir / carrier_ext / "plain" / p_ext /p_type
                        out_dir_plain.mkdir(parents=True, exist_ok=True)
                        
                        out_file_name = f"{payload_file.stem}_{p_type}{payload_file.suffix}"
                        cmd_plain = [
                            "python3", str(poly_script), str(carrier_file), 
                            str(payload_file), str(out_dir_plain / out_file_name), 
                            "--type", p_type
                        ]
                        run_command(cmd_plain, writer, payload_file.name, p_type, False)
                        
                        # -- Variant 2: OBFUSCATED (With -o) --
                        out_dir_obf = output_base_dir / carrier_ext / "obfuscated" / p_ext / p_type
                        out_dir_obf.mkdir(parents=True, exist_ok=True)
                        
                        cmd_obf = [
                            "python3", str(poly_script), str(carrier_file), 
                            str(payload_file), str(out_dir_obf / out_file_name), 
                            "--type", p_type, "-o"
                        ]


                        run_command(cmd_obf, writer, payload_file.name, p_type, True)
                        
                    # B. Generate 'original' obfuscated variant (Once per payload)
                    if payload_file.name not in originals_processed:
                        out_dir_orig = output_base_dir / "monoglots" / "obfuscated" / p_ext
                        out_dir_orig.mkdir(parents=True, exist_ok=True)
                        
                        out_name_orig = f"{payload_file.stem}_original_obf{payload_file.suffix}"
                        
                        # We use the current carrier because it is a verified valid combination
                        cmd_orig = [
                            "python3", str(poly_script), str(carrier_file), 
                            str(payload_file), str(out_dir_orig / out_name_orig), 
                            "--type", "original", "-o"
                        ]
                        run_command(cmd_orig, writer, payload_file.name, "original", True)
                        
                        originals_processed.add(payload_file.name)

    print(f"\n[+] Process completed. Results saved in: {csv_path.name}")

if __name__ == "__main__":
    generate_polyglots()