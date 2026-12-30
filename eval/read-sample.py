# Prints the files of a malware sample (a zip, usually with a password, or a tar.gz) as JSON.
# Reads in memory; writes and runs nothing.
import base64, json, sys, tarfile, zipfile

MAX_FILE, MAX_ALL = 60_000_000, 200_000_000


def entries(path):
    """Every file in the archive, as (name, size, a function that reads it)."""
    if path.endswith('.tar.gz'):
        archive = tarfile.open(path)
        return [(m.name, m.size, lambda m=m: archive.extractfile(m).read()) for m in archive if m.isfile()]
    archive = zipfile.ZipFile(path)
    return [(i.filename, i.file_size, lambda i=i: archive.read(i, pwd=b'infected')) for i in archive.infolist() if not i.is_dir()]


out, total = {}, 0
for name, size, read in entries(sys.argv[1]):
    if size > MAX_FILE:
        continue
    total += size
    if total > MAX_ALL:
        break
    out[name] = base64.b64encode(read()).decode()
json.dump(out, sys.stdout)
