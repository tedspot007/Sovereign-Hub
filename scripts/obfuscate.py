import base64
import zlib
import marshal

def obfuscate_code(file_path, output_path):
    """
    Institutional-grade obfuscation:
    1. Compiles Python to Bytecode (marshal)
    2. Compresses the bytecode (zlib)
    3. Encodes to Base64
    4. Wraps in a loader that executes the payload in memory
    """
    with open(file_path, 'rb') as f:
        code = compile(f.read(), file_path, 'exec')
        marshalled = marshal.dumps(code)
        compressed = zlib.compress(marshalled)
        encoded = base64.b64encode(compressed).decode('utf-8')

    payload = f"import base64, zlib, marshal; exec(marshal.loads(zlib.decompress(base64.b64decode('{encoded}'))))"

    with open(output_path, 'w') as f:
        f.write(payload)

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 2:
        obfuscate_code(sys.argv[1], sys.argv[2])
    else:
        print("Usage: python obfuscate.py <input_file> <output_file>")
