import os
import shutil
import pyzipper
from pathlib import Path

ZIP_PASSWORD = b"infected"

script_dir = Path(__file__).resolve().parent
base_dir = script_dir.parent

def process_malware_zips():
    # Resolve base paths
    
    
    # Updated source and base destination directories
    zips_dir = base_dir / "original_malware_zips"
    base_malware_dir = base_dir / "malware"  / "monoglots" / "plain"

    if not zips_dir.exists():
        print(f"[-] Error: Directory not found: {zips_dir}")
        return

    print(f"[*] Scanning ZIPs in: {zips_dir.name}/")

    # Iterate directly over all ZIP files in the root of original_malware_zips
    for zip_path in zips_dir.glob("*.zip"):
        print(f"\n[*] Processing: {zip_path.name}")
        
        try:
            with pyzipper.AESZipFile(zip_path, 'r') as zf:
                zf.setpassword(ZIP_PASSWORD)
                
                file_list = zf.namelist()
                
                if not file_list:
                    print(f"  [!] Archive is empty: {zip_path.name}")
                    continue
                
                # Alert if there is more than 1 script per file
                if len(file_list) > 1:
                    print(f"  [!] WARNING: {zip_path.name} contains {len(file_list)} files. Only the first will be extracted.")

                target_filename = file_list[0]
                
                # Extract the file temporarily to the current ZIP directory
                extracted_file_path = Path(zf.extract(target_filename, path=zips_dir))
                
                # Retrieve the file extension to dynamically create the destination folder
                actual_ext = extracted_file_path.suffix.lower().lstrip('.')
                if not actual_ext:
                    actual_ext = "no_extension"
                
                # Create the specific extension directory dynamically
                destination_dir = base_malware_dir / actual_ext
                destination_dir.mkdir(parents=True, exist_ok=True)
                
                final_path = destination_dir / extracted_file_path.name

                # Handle collisions and move the file to its final destination
                if final_path.exists():
                    print(f"  [!] WARNING: File '{final_path.name}' already exists in destination. Skipping to prevent overwriting.")
                    extracted_file_path.unlink()  # Clean up the temporarily extracted file
                else:
                    shutil.move(str(extracted_file_path), str(final_path))
                    print(f"  [+] Extracted and moved to: malware/plain/monoglots/original/{actual_ext}/{final_path.name}")
                    
        except RuntimeError as e:
            if 'Bad password' in str(e):
                print(f"  [-] Error: Incorrect password for {zip_path.name}")
            else:
                print(f"  [-] Execution error in {zip_path.name}: {e}")
        except pyzipper.BadZipFile:
            print(f"  [-] Error: {zip_path.name} is not a valid ZIP file or is corrupted.")
        except Exception as e:
            print(f"  [-] Unexpected error with {zip_path.name}: {e}")


    print("\n[*] Files per directory:")
    for directory in sorted(base_malware_dir.iterdir()):
        if directory.is_dir():
            file_count = sum(1 for item in directory.iterdir() if item.is_file())
            print(f"  {directory.name}: {file_count} files")

if __name__ == "__main__":
    process_malware_zips()