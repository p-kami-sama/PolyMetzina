import csv
import time
import json
import requests
from pathlib import Path

# ==========================================
# CONFIGURATION
# ==========================================
# VirusTotal Public API allows 4 requests per minute.
DELAY_SECONDS = 16 
VT_API_URL = "https://www.virustotal.com/api/v3/files"
MAX_CALLS_PER_KEY = 500

class APIKeyManager:
    def __init__(self, key_path):
        if not key_path.exists():
            print(f"[!] Error: File with API keys not found in {key_path}")
            exit(1)
        with open(key_path, 'r', encoding='utf-8') as f:
            # Filter empty lines
            self.keys = [line.strip() for line in f if line.strip()]
        
        if not self.keys:
            print(f"[!] Error: No API keys found in {key_path}")
            exit(1)
            
        self.current_index = 0
        self.calls_this_key = 0
        
        self._print_current_status()

    def get_current_key(self):
        if self.current_index < len(self.keys):
            return self.keys[self.current_index]
        return None

    def record_call(self):
        """Registers a consumed request and switches keys if the limit of 500 is reached."""
        self.calls_this_key += 1
        if self.calls_this_key >= MAX_CALLS_PER_KEY:
            print(f"\n    [!] LLimit of {MAX_CALLS_PER_KEY} calls reached safely.")
            self.next_key()

    def next_key(self):
        """Forces the jump to the next available API key."""
        self.current_index += 1
        self.calls_this_key = 0
        self._print_current_status()

    def _print_current_status(self):
        if self.current_index < len(self.keys):
            prefix = self.keys[self.current_index][:6] + "..."
            print(f"\n    [*] Using API Key {self.current_index + 1}/{len(self.keys)} [Prefix: {prefix}]")
        else:
            print(f"\n    [!] ATTENTION: No more API keys available in the repository.")

def load_processed_files(csv_filepath):
    """Returns a set of relative paths that have already been processed successfully."""
    processed = set()
    if not csv_filepath.exists():
        return processed

    with open(csv_filepath, 'r', newline='', encoding='utf-8') as csvfile:
        reader = csv.DictReader(csvfile)
        for row in reader:
            if row.get("Status") == "Success":
                processed.add(row["Relative_Path"])
    
    return processed

def log_to_csv(csv_filepath, relative_path, vt_id, status):
    """Saves the operation record in the CSV."""
    file_exists = csv_filepath.exists()
    
    with open(csv_filepath, 'a', newline='', encoding='utf-8') as csvfile:
        writer = csv.writer(csvfile)
        if not file_exists:
            writer.writerow(["Relative_Path", "VT_Analysis_ID", "Status"])
        writer.writerow([relative_path, vt_id, status])

def process_uploads(malware_dir, responses_dir, key_manager):
    # Ensure that the root directory for responses exists
    responses_dir.mkdir(parents=True, exist_ok=True)
    
    # Global centralized logging
    csv_log_path = responses_dir / "upload_log.csv"
    processed_files = load_processed_files(csv_log_path)
    
    # Explore recursively the folders
    for sample_path in malware_dir.rglob("*"):
        if not sample_path.is_file():
            continue
            
        rel_file_path = sample_path.relative_to(malware_dir)
        rel_file_str = str(rel_file_path)
        
        # Avoid uploading files that have already been analyzed (support for resuming state)
        if rel_file_str in processed_files:
            continue
            
        # Replicate the original folder structure in responses_virustotal/
        result_target_folder = responses_dir / rel_file_path.parent
        result_target_folder.mkdir(parents=True, exist_ok=True)
        filename = sample_path.name
        
        print(f"\n  [>] Uploading '{rel_file_str}'...")
        
        file_processed = False
        while not file_processed:
            api_key = key_manager.get_current_key()
            if not api_key:
                print("  [!] Execution aborted: All quotas and API keys exhausted.")
                return False  # Returns False indicating that we should stop the global script
                
            headers = {"x-apikey": api_key}
            
            try:
                with open(sample_path, 'rb') as f:
                    files = {'file': (filename, f)}
                    response = requests.post(VT_API_URL, headers=headers, files=files)
                
                # Consume a call regardless of success
                key_manager.record_call()
                
                if response.status_code == 200:
                    data = response.json()
                    analysis_id = data.get("data", {}).get("id", "UNKNOWN_ID")
                    
                    print(f"      [+] Success! Analysis ID: {analysis_id}")
                    log_to_csv(csv_log_path, rel_file_str, analysis_id, "Success")
                    
                    json_result_path = result_target_folder / f"{filename}_vt_upload_response.json"
                    with open(json_result_path, "w", encoding="utf-8") as json_file:
                        json.dump(data, json_file, indent=4)
                        
                    file_processed = True
                    
                elif response.status_code == 429:
                    print(f"      [!] HTTP 429: Rate limit detected (VirusTotal). Changing password immediately...")
                    key_manager.next_key()
                    # Not activate "file_processed = True" so that the loop would retry with the new key.
                    # Don't add time.sleep to rotate to the next key immediately.
                    continue
                    
                else:
                    print(f"      [x] Error {response.status_code}: {response.text}")
                    log_to_csv(csv_log_path, rel_file_str, "N/A", f"HTTP_{response.status_code}")
                    file_processed = True
            
            except Exception as e:
                print(f"      [x] Exception during upload: {e}")
                log_to_csv(csv_log_path, rel_file_str, "N/A", f"Exception: {e}")
                file_processed = True

            # Mandatory pause to avoid IP ban
            print(f"      [z] Waiting {DELAY_SECONDS} seconds to protect the IP...")
            time.sleep(DELAY_SECONDS)

    return True  # Everything completed successfully

if __name__ == "__main__":
    print("[*] Starting upload sequence to VirusTotal (Secure Sequential Mode)...")
    
    script_dir = Path(__file__).resolve().parent
    base_dir = script_dir.parent
    api_key_path = script_dir / "api_keys" / "virustotal_api_key.txt"

    # We instantiated the global manager so that the key quota persists in both phases
    key_manager = APIKeyManager(api_key_path)

    print("\n" + "="*50)
    print("[*] Phase 1: Normal Directory Uploads to VirusTotal")
    print("="*50)
    malware_dir = base_dir / "malware"
    responses_dir = base_dir / "responses_virustotal"
    
    # If Phase 1 exhausts the keys, we cancel the entire execution before Phase 2
    process_uploads(malware_dir, responses_dir, key_manager)
    
    
    print("\n[*] Script finished.")