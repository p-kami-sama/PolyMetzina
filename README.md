# PolyMetzina

PolyMetzina is a research-oriented tool for generating polyglot files. It combines multiple carrier files (BMP, JPG, PDF, ZIP) with parasitic files (Bash, JavaScript, PHP, and Python) using various injection strategies (comment insertion, offset manipulation, partial overwrite, pre-applied, and post-append) while ensuring the validity of both formats. It can also Base64 encode the payload. In addition to the source code, this repository also includes 3,400 samples of malicious files used to investigate the viability of polyglots as an attack vector, as well as the results of analyzing all the files on [VirusTotal](www.virustotal.com) and [Triage](https://tria.ge/).


> ⚠️ **WARNING / DISCLAIMER** > This repository contains **live malware samples** used strictly for academic research and evaluation. The malicious files are stored inside password-protected `.zip` archives to prevent accidental execution.
>
> **All malware samples are in folders `malware` and `original_malware_zips`, proceed with caution.**
>
> The password for all malware zip files is: `infected`


---
## 📂 Directory Structure

The repository is organized to support both the polyglot generation framework and the reproduction of the experimental data presented in our research:

* **`poly.py`**: The main Python script used as an extensible entry point to manage the rest of the project's files, which are specialized for each of the carrier formats.
* **`automated_task_scripts/`**: A set of auxiliary scripts used to automate the batch generation of polyglots, submit files for analysis to VirusTotal and Triage, obtain the results, and summarize the information obtained.
* **`malware/`**: All malware samples created and used during the research. Contains both polyglots and monoglots organized into different subfolders.
* **`original_malware_zips/`**: Las muestras de malware originales utilizadas en los experimentos en archivos ZIP protegidos con la contraseña `infected`.
* **`samples/`**: All benign carrier files used to create the polyglots.




---

## ⚙️ How it Works: `make_pdf_polyglot.py`
The main tool takes a benign file and a payload script and merges them into a single valid polyglot file. The tool supports five distinct injection techniques;

### Positional Arguments
* `carrier_file_path`: Path to the base file (BMP, JPG, PDF, ZIP).
* `payload_file_path`: Path to the payload file (Bash, JavaScript, PHP, Python).
* `output_file_path`: Path for the resulting output file.

### Options
* `-h`, `--help`: Show a help message and exit.
* `-v`, `--verbose`: Enables detailed logging output.
* `-o`, `--obfuscate`: Hides the presence of the payload in the Carrier file structure by encoding it in Base64.
* `-l`, `--list`: Displays the list of polyglot combinations that can be created and ends the program.
* `-t`, `--type` :  Injection strategy to use. Valid options: {stack,cavity,zipper,original}. Original won't modify the structure of the script, just can apply obfuscation if the flag -o is set.


### Usage Examples
```bash
python3 poly.py image.bmp payload.js output_polyglot.bmp --type offset-manipulation --obfuscate  
```
