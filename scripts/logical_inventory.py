"""Count logical expression and target features in the pinned database generation."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import tarfile

from build_pinned_hash_index import ARCHIVES


def inventory(directory):
    ignores = {}
    databases = []
    for name, expected in ARCHIVES.items():
        path = directory / f"{name}.cvd"
        with path.open("rb") as archive:
            checksum = hashlib.sha256()
            for chunk in iter(lambda: archive.read(1024 * 1024), b""):
                checksum.update(chunk)
            if checksum.hexdigest() != expected:
                raise ValueError(f"{path}: SHA-256 differs from the verified generation")
            archive.seek(512)
            with tarfile.open(fileobj=archive, mode="r|gz") as stream:
                for member in stream:
                    if not member.isfile():
                        continue
                    if member.name == f"{name}.ldb":
                        databases.append(stream.extractfile(member).read())
                    elif member.name in (f"{name}.ign", f"{name}.ign2"):
                        for line in stream.extractfile(member):
                            line = line.rstrip(b"\r\n")
                            if line.startswith(b"#") or not line:
                                continue
                            fields = line.split(b":")
                            if len(fields) == 1:
                                ignores[fields[0]] = None
                            elif len(fields) == 2:
                                ignores[fields[0]] = fields[1].lower()
                            elif len(fields) == 3:
                                ignores[fields[2]] = None
                            else:
                                raise ValueError("unsupported ignore entry")
    expressions, targets, attributes = Counter(), Counter(), Counter()
    for database in databases:
        for line in database.splitlines():
            if line.startswith(b"#"):
                continue
            name, title, expression, _ = line.split(b";", 3)
            if name.endswith(b"}"):
                name = name.split(b".{", 1)[0]
            elif name.endswith(b".UNOFFICIAL"):
                name = name[:-len(b".UNOFFICIAL")]
            if name in ignores and (
                ignores[name] is None or hashlib.md5(line).hexdigest().encode() == ignores[name]
            ):
                continue
            fields = dict(field.split(b":", 1) for field in title.split(b","))
            if b"Engine" in fields:
                low, high = map(int, fields[b"Engine"].split(b"-"))
                if not low <= 213 <= high:
                    continue
            targets[int(fields[b"Target"])] += 1
            for operator in b"&|(=><,":
                if operator in expression:
                    expressions[chr(operator)] += 1
            attributes.update(key.decode() for key in fields if key not in (b"Engine", b"Target"))
    return {
        "active": sum(targets.values()),
        "expressions": expressions,
        "targets": targets,
        "target_attributes": attributes,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database_directory", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(inventory(args.database_directory), indent=2, sort_keys=True))
    except (OSError, ValueError, tarfile.TarError) as error:
        parser.exit(1, f"inventory failed: {error}\n")


if __name__ == "__main__":
    main()
