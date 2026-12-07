import os, sys
import csv
import json
import hashlib
from datetime import datetime
from pathlib import Path

# ==========================================
# CONFIGURATION
# ==========================================
OUTPUT_CSV_NAME = "sumarized_results.csv"

# ==========================================
# AUXILIARY FUNCTIONS
# ==========================================

def calculate_sha256(filepath):
    """Calculates the SHA256 of a physical file."""
    sha256_hash = hashlib.sha256()
    with open(filepath, "rb") as f:
        # Read in blocks in case of large files
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def get_carrier_type(path_str):
    path_str = path_str.lower()
    for c in ['bmp', 'jpg', 'pdf', 'zip', 'monoglot']:
        if c in path_str: return c
    return 'unknown'

def get_payload_type(path_str):
    path_str = path_str.lower()
    if 'js' in path_str or 'javascript' in path_str: return 'js'
    if 'php' in path_str: return 'php'
    if 'py' in path_str or 'python' in path_str: return 'py'
    if 'sh' in path_str or 'bash' in path_str: return 'sh'
    return 'unknown'

def get_polyglot_type(path_str):
    path_str = path_str.lower()
    if 'monoglot' in path_str: return 'original'
    types = [
        'original', 'pre-append', 'post-append', 
        'comment-insertion', 'offset-manipulation', 'partial-overwrite',
    ]
    for t in types:
        if t in path_str: return t
    return 'unknown'

def parse_vt_report(json_path):
    """Extracts statistics and date from the VirusTotal JSON report."""
    vt_data = {
        'vt_malicious': -1, 'vt_suspicious': -1, 'vt_undetected': -1, 
        'vt_harmless': -1, 'vt_timeout': -1, 'vt_confirmed_timeout': -1, 
        'vt_failure': -1, 'vt_type_unsupported': -1, 'vt_engines_used': -1, 
        'vt_date': 'N/A'
    }
    
    if not json_path.exists():
        return vt_data
        
    try:
        with open(json_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            
        attributes = data.get("data", {}).get("attributes", {})
        stats = attributes.get("stats", {})
        
        # mAP the stats to the vt_data dictionary
        for key in vt_data.keys():
            if key.startswith('vt_') and key not in ['vt_engines_used', 'vt_date']:
                stat_key = key.replace('vt_', '')
                vt_data[key] = stats.get(stat_key, 0)
                
        # Calculate the total number of engines used based on the stats
        vt_data['vt_engines_used'] = sum(
            val for k, val in vt_data.items() 
            if k.startswith('vt_') and k not in ['vt_engines_used', 'vt_date']
        )
        
        # Extract and format date (VT returns it as a Unix timestamp)
        date_ts = attributes.get("date")
        if date_ts:
            vt_data['vt_date'] = datetime.utcfromtimestamp(date_ts).isoformat() + "Z"
            
    except Exception as e:
        print(f"      [x] Error parsing VT JSON {json_path.name}: {e}")
        
    return vt_data

def parse_triage_report(json_path):
    """Extracts the score and date from the Triage JSON report."""
    triage_data = {'triage_score': 'N/A', 'triage_date': 'N/A'}
    
    if not json_path.exists():
        return triage_data
        
    try:
        with open(json_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            
        triage_data['triage_score'] = data.get("score", "N/A")
        # Depending on the endpoint, the date may be in "submitted" or "created"
        triage_data['triage_date'] = data.get("submitted", data.get("created", "N/A"))
        
    except Exception as e:
        print(f"      [x] Error parsing Triage JSON {json_path.name}: {e}")
        
    return triage_data

# ==========================================
# MAIN FUNCTION
# ==========================================

def compile_dataset(base_dir):
    output_csv = base_dir / OUTPUT_CSV_NAME
    
    headers = [
        'name', 'sha256', 'original_file_sha256', 
        'carrier_file_type', 'payload_file_type', 'polyglot_type', 'obfuscated', 
        'vt_malicious', 'vt_suspicious', 'vt_undetected', 'vt_harmless', 
        'vt_timeout', 'vt_confirmed_timeout', 'vt_failure', 'vt_type_unsupported', 
        'vt_engines_used', 'vt_date', 
        'triage_score', 'triage_date'
    ]
    
    # Open main CSV for writing
    with open(output_csv, 'w', newline='', encoding='utf-8') as csvfile:
        writer = csv.DictReader(csvfile)
        writer = csv.DictWriter(csvfile, fieldnames=headers)
        writer.writeheader()
        
        # Explore both malware directories
        malware_dir = base_dir / "malware"
        
        processed_count = 0
            
        print(f"\n[*] Analizando directorio: {malware_dir}...")
        
        # Recursively search for all malware files
        for file_path in malware_dir.rglob("*"):
            if not file_path.is_file() or file_path.suffix == ".csv":
                continue
                
            rel_path = file_path.relative_to(malware_dir)
            rel_path_str = str(rel_path)
            filename = file_path.name
            
            print(f"  [>] Processing: {rel_path_str}")
            print(rel_path_str)
            obfucated = "/obfuscated/" in rel_path_str
            # 1. File Metadata
            row = {
                'name': filename,
                'sha256': calculate_sha256(file_path),
                'original_file_sha256': filename[:64],
                'carrier_file_type': get_carrier_type(rel_path_str),
                'payload_file_type': get_payload_type(rel_path_str),
                'polyglot_type': get_polyglot_type(rel_path_str),
                'obfuscated': obfucated
            }
            
            # 2. Paths to JSON reports (depends on whether it is obfuscated or not)
            
            vt_json_path = base_dir / f"results_virustotal" / rel_path.parent / f"{filename}_report.json"
            triage_json_path = base_dir / f"results_triage" / rel_path.parent / f"{filename}_triage_report.json"
            
            # 3. Extract info from VT and Triage
            vt_data = parse_vt_report(vt_json_path)
            triage_data = parse_triage_report(triage_json_path)
            
            # Merge all dictionaries in the row
            row.update(vt_data)
            row.update(triage_data)
            
            # Write to the CSV
            writer.writerow(row)
            processed_count += 1

    print(f"\n[+] Process completed! {processed_count} files have been consolidated.")
    print(f"[+] Final dataset saved to: {output_csv}")

if __name__ == "__main__":
    print("[*] Starting dataset compilation...")
    script_dir = Path(__file__).resolve().parent
    base_dir = script_dir.parent  # Asumes that the script runs from a subfolder (e.g., /scripts)
    
    compile_dataset(base_dir)