import argparse
import sys
import os

sys.path.append('.')


try:
	import obfuscation_techniques as obfuscation_techniques
except ImportError:
	print('[ERROR]: Could not import local "obfuscation_techniques.py" module. Please ensure it is in the same directory as this script.')
	sys.exit(1)

try:
	import merge_pdf as merge_pdf
except ImportError:
	print('[ERROR]: Could not import local "merge_pdf.py" module. Please ensure it is in the same directory as this script.')
	sys.exit(1)

try:
	import merge_bitmap as merge_bitmap
except ImportError:
	print('[ERROR]: Could not import local "merge_bitmap.py" module. Please ensure it is in the same directory as this script.')
	sys.exit(1)

try:
	import merge_zip as merge_zip
except ImportError:
	print('[ERROR]: Could not import local "merge_zip.py" module. Please ensure it is in the same directory as this script.')
	sys.exit(1)

try:
	 import merge_jpg as merge_jpg
except ImportError:
	print('[ERROR]: Could not import local "merge_jpg.py" module. Please ensure it is in the same directory as this script.')
	sys.exit(1)




combinations_list = {
	'.pdf': merge_pdf.valid_payload_extensions,
	'.zip': merge_zip.valid_payload_extensions,
	'.bmp': merge_bitmap.valid_payload_extensions,
	'.jpg': merge_jpg.valid_payload_extensions,
}
valid_polyglot_types = {
	'.pdf': merge_pdf.valid_polyglot_types,
	'.zip': merge_zip.valid_polyglot_types,
	'.bmp': merge_bitmap.valid_polyglot_types,
	'.jpg': merge_jpg.valid_polyglot_types,
}

types_of_polyglots = [
	'original',		# Does not modify the structure of the script, just can apply obfuscation if the flag -o is set
	
	'pre-append',		# Inserts the payload before the carrier file
	'post-append',		# appends the payload at the end of the carrier file
	'comment-insertion',	# Inserts the payload into a comment section of the carrier file
	'offset-manipulation',  # Makes a gap manipulating pointers the pointers of the carrier file 
	'partial-overwrite'	 # overwrites part of the data with the payload
]


def get_extension(path: str) -> str:
    return os.path.splitext(path)[1].lower()





class ListAction(argparse.Action):
	def __call__(self, parser, namespace, values, option_string=None):
		print("Lista de combinaciones disponibles:")
		for carrier in combinations_list.keys():
			print(f"- carrier: {carrier}")
			print(f"    payload extensions: {', '.join(combinations_list[carrier])}")
			print(f"    polyglot types: {', '.join(valid_polyglot_types[carrier])}\n")
		parser.exit()





def main():
	# 1. Initialize the parser
	parser = argparse.ArgumentParser(
		description="Script to create polyglot files.",
		epilog="Usage example: python3 poly.py input.pdf payload.js result.pdf --type pre-append --obfuscate -v"
	)

	

	# 2. Define the 3 file paths as POSITIONAL arguments
	# The user MUST provide them in this exact order.
	parser.add_argument("carrier_file_path", type=str, help="Path to the base file (e.g., original PDF).")
	parser.add_argument("payload_file_path", type=str, help="Path to the payload file (e.g., JavaScript).")
	parser.add_argument("output_file_path", type=str, help="Path for the resulting output file.")

	# 3. Define the boolean verbose flag (Optional, hence the dashes)
	parser.add_argument("-v", "--verbose", action="store_true", help="Enables detailed logging output.")
	parser.add_argument("-o", "--obfuscate", action="store_true", help="Hides the presence of the payload in the Carrier file structure by encoding it in Base64.")


	# parser.add_argument("-l", "--list", action="store_true", help="Displays the list of polyglot combinations that can be created and ends the program.")
	# --list como acción especial
	parser.add_argument(
		"-l", "--list",
		nargs=0,
		action=ListAction,
		help="Displays the list of polyglot combinations that can be created and ends the program."
	)




	# 4. Define the 'type' argument restricted to 6 options (Flag required)
	parser.add_argument(
		"-t", "--type", 
		required=True, 
		choices=types_of_polyglots, 
		help=f"Injection strategy to use. Valid options: {', '.join(types_of_polyglots)}. Original won't modify the structure of the script, just can apply obfuscation if the flag -o is set"
	)


	# 5. Parse the user input
	args = parser.parse_args()

	# --- PROGRAM LOGIC STARTS HERE ---

	if args.list:
		print('list')

		sys.exit(0)


	# Branching based on the chosen type
	if args.verbose:
		print(f"Base file: {args.carrier_file_path}")
		print(f"Payload file: {args.payload_file_path}")
		print(f"Output file: {args.output_file_path}")
		if args.obfuscate:
			print("[*] Executing {args.type} algorithm with OBFUSCATION...")
		else:
			print("[*] Executing {args.type} algorithm (without obfuscation)...")

		  

	if args.type == "original":
		payload_file_path = args.payload_file_path
		with open(payload_file_path, 'rb') as payload_f:
			payload_data = payload_f.read()	
			
		if args.obfuscate:
			payload_data = obfuscation_techniques.obfuscate_payload(payload_data, get_extension(payload_file_path))
		# if -t original and no -o, we simply copy the payload to the output file without modifying it
		with open(args.output_file_path, 'wb') as output_f:
			output_f.write(payload_data)  

		
	else:

		# check carrier file extension
		match get_extension(args.carrier_file_path):
			case '.pdf':
				merge_pdf.merge_pdf(args.carrier_file_path, args.payload_file_path, args.output_file_path, args.type, args.verbose, args.obfuscate)
			case '.zip':
				merge_zip.merge_zip(args.carrier_file_path, args.payload_file_path, args.output_file_path, args.type, args.verbose, args.obfuscate)
			case '.bmp':
				merge_bitmap.merge_bitmap(args.carrier_file_path, args.payload_file_path, args.output_file_path, args.type, args.verbose, args.obfuscate)
			case '.jpg':
				merge_jpg.merge_jpg(args.carrier_file_path, args.payload_file_path, args.output_file_path, args.type, args.verbose, args.obfuscate)
			case _:
				print(f"[ERROR]: Invalid carrier file: Must be one of: {', '.join(combinations_list.keys())}.")
				sys.exit(1)







	



if __name__ == "__main__":
	main()