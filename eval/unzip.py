# Prints the files of a password-protected sample as JSON. Reads in memory; writes and runs nothing.
import base64, json, sys, zipfile
out = {}
with zipfile.ZipFile(sys.argv[1]) as z:
    total = 0
    for i in z.infolist():
        if i.is_dir() or i.file_size > 60_000_000: continue
        total += i.file_size
        if total > 200_000_000: break
        out[i.filename] = base64.b64encode(z.read(i, pwd=b'infected')).decode()
json.dump(out, sys.stdout)
