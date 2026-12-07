To replicate the experiment, you must run the following scripts in the given order.

First, write your own API keys in the corresponding .txt files inside "api_keys" folder.

Then, run the following scripts from within this directory in the given order.

Keep in mind that this may take several hours or even several days, depending on the type of API key you have and the maximum number of queries per day.

Extract all the files within the ZIP archive from the "malware_zips" folder using the password `infected` and save them in the "malware" subdirectory according to their extension.
> python3 extract_and_sort.py

Create polyglot files from the original malware in the "malware" folder using "sample.pdf" as the PDF file using the "make_pdf_polyglot.py" script Create the file ```polyglot_generation_results```
> python3 create_polyglots.py

Send all files in the "malware" directory to VirusTotal slowly and save the responses in the "responses_virustotal" directory.
> python3 upload_files_virustotal.py

It slowly retrieves the VirusTotal scan results and saves them in the "results_virustotal" directory.
> python3 get_virustotal_results

Send all files in the "malware" directory to Triage slowly and save the responses in the "responses_triage" directory.
> python3 upload upload_files_triage.py

It slowly retrieves the Triage scan results and saves them in the "results_virustotal" directory.
> python3 get_triage_results.py

Create file ```sumarized_results.csv``` where the results from VirusTotal and Triage are collected.
> python3 7_summarize_results.py


malware/
    monoglots pdf zip jpg bmp
    obfuscated plain
    lang   py js php sh
    type    pre-append, post-append ...


     "malware"  / "" / "plain"

    original malware in:
     malware/monoglots/plain/
     
     
     vt_suspicious siempre 0
     vt_harmless SIEMPRE 0
     vt_timeout hay 1075
     vt_confirmed_timeout SIEMPRE 0
     
vt_failure     1571
vt_type_unsupported siemrpe 0

# carrier_file_type_pone none, mejor monoglot?



# No funciona 'obfuscated', siempre es FALSE
     
     
# PROBLEMA CON polyglot_type
200 unknown en F, 'polyglot_type'	-> los originales NO ofuscados


offset-manipulation
post-append
partial-overwrite
comment-insertion
pre-append
unknown
original

