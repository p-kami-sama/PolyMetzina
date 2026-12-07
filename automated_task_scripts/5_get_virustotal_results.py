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
MAX_CALLS_PER_KEY = 500

class APIKeyManager:
    def __init__(self, key_path):
        if not key_path.exists():
            print(f"[!] Error: API key file not found in {key_path}")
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

def load_already_analyzed(csv_filepath):
    """Returns a set with the relative paths that have already completed their analysis."""
    analyzed = set()
    if not csv_filepath.exists():
        return analyzed

    with open(csv_filepath, 'r', newline='', encoding='utf-8') as csvfile:
        reader = csv.DictReader(csvfile)
        for row in reader:
            if row.get("Analysis_Status") == "completed":
                analyzed.add(row["Relative_Path"])
    return analyzed

def log_final_result(csv_filepath, relative_path, vt_id, status, malicious, undetected):
    """Saves the final analysis result in the centralized CSV."""
    file_exists = csv_filepath.exists()
    
    with open(csv_filepath, 'a', newline='', encoding='utf-8') as csvfile:
        writer = csv.writer(csvfile)
        if not file_exists:
            writer.writerow(["Relative_Path", "VT_Analysis_ID", "Analysis_Status", "Malicious_Engines", "Undetected_Engines"])
        writer.writerow([relative_path, vt_id, status, malicious, undetected])

def process_results(responses_dir, results_dir, key_manager):
    results_dir.mkdir(parents=True, exist_ok=True)
    
    upload_log_path = responses_dir / "upload_log.csv"
    if not upload_log_path.exists():
        print(f"[-] No upload log found in {upload_log_path}. Skipping directory.")
        return True

    final_results_path = results_dir / "final_analysis_results.csv"
    already_analyzed = load_already_analyzed(final_results_path)
    
    # 1. Read all the upload CSV tasks
    pending_tasks = []
    with open(upload_log_path, 'r', newline='', encoding='utf-8') as upload_csv:
        reader = csv.DictReader(upload_csv)
        for row in reader:
            rel_file_str = row.get("Relative_Path")
            analysis_id = row.get("VT_Analysis_ID")
            upload_status = row.get("Status")
            
            if upload_status != "Success":
                continue
                
            if rel_file_str in already_analyzed:
                continue
                
            pending_tasks.append((rel_file_str, analysis_id))

    total_tasks = len(pending_tasks)
    if total_tasks == 0:
        print(f"[*] There are no new pending analyses to consult in {responses_dir.name}.")
        return True

    print(f"\n[*] Found {total_tasks} pending analyses in {responses_dir.name}.")

    # 2. Process each result query sequentially
    for rel_file_str, analysis_id in pending_tasks:
        filename = Path(rel_file_str).name
        print(f"\n  [>] Checking ID of '{rel_file_str}'...")
        
        task_processed = False
        while not task_processed:
            api_key = key_manager.get_current_key()
            if not api_key:
                print("  [!] Execution aborted: All quotas and API keys exhausted.")
                return False  # Cancel the entire process
                
            headers = {"x-apikey": api_key}
            url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
            
            try:
                response = requests.get(url, headers=headers)
                key_manager.record_call()
                
                if response.status_code == 200:
                    data = response.json()
                    attributes = data.get("data", {}).get("attributes", {})
                    status = attributes.get("status", "unknown")
                    
                    if status == "completed":
                        stats = attributes.get("stats", {})
                        malicious = stats.get("malicious", 0)
                        undetected = stats.get("undetected", 0)
                        
                        print(f"      [+] Completed: '{filename}' -> {malicious} engines detected it.")
                        log_final_result(final_results_path, rel_file_str, analysis_id, status, malicious, undetected)
                        
                        # Replicate the directory structure in the results folder
                        rel_dir = Path(rel_file_str).parent
                        target_dir = results_dir / rel_dir
                        target_dir.mkdir(parents=True, exist_ok=True)
                        
                        # Save the complete JSON report
                        report_path = target_dir / f"{filename}_report.json"
                        with open(report_path, "w", encoding="utf-8") as f:
                            json.dump(data, f, indent=4)
                            
                    elif status in ["queued", "in-progress"]:
                        print(f"      [-] Still processing in VT (Status: {status}) for '{filename}'.")
                        # It is recorded as incomplete (not added to 'already analyzed') for future reference.
                        log_final_result(final_results_path, rel_file_str, analysis_id, status, "N/A", "N/A")
                        
                    task_processed = True
                    
                elif response.status_code == 429:
                    print(f"      [!] HTTP 429: Rate limit exceeded. Switching to the next API key...")
                    key_manager.next_key()
                    # We did not set task_processed = True to immediately retry the same sample with the new key
                    continue
                    
                else:
                    print(f"      [x] Error {response.status_code} for '{filename}': {response.text}")
                    log_final_result(final_results_path, rel_file_str, analysis_id, f"HTTP_{response.status_code}", "N/A", "N/A")
                    task_processed = True
                    
            except Exception as e:
                print(f"      [x] Exception in '{filename}': {e}")
                log_final_result(final_results_path, rel_file_str, analysis_id, f"Exception: {e}", "N/A", "N/A")
                task_processed = True

            # Pausa obligatoria entre consultas para proteger la IP
            print(f" [z] Waiting {DELAY_SECONDS} seconds to protect the IP...")
            time.sleep(DELAY_SECONDS)

    return True

if __name__ == "__main__":
    print("[*] Starting secure sequential query of VirusTotal results...")
    
    script_dir = Path(__file__).resolve().parent
    base_dir = script_dir.parent
    api_key_path = script_dir / "api_keys" / "virustotal_api_key.txt"
    
    key_manager = APIKeyManager(api_key_path)

    print("\n" + "="*50)
    print("[*] Phase 1: Obtaining malware results from VirusTotal")
    print("="*50)
    responses_dir = base_dir / "responses_virustotal"
    results_dir = base_dir / "results_virustotal"
    
    process_results(responses_dir, results_dir, key_manager)

    print("\n[*] Process completed.")