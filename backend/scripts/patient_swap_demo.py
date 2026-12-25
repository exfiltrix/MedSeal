"""Two DICOM files for the "someone else's X-ray" demo: friend.dcm and the same image under another name.

    .venv/bin/python -m scripts.patient_swap_demo SOURCE.dcm --out "$R"

Seal friend.dcm, then verify renamed.dcm: pixels and PatientID are identical, only PatientName differs.
"""
import argparse
from pathlib import Path

import pydicom


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("source")
    ap.add_argument("--out", required=True, help="directory for the two files, normally the rehearsal directory")
    ap.add_argument("--name", default="NORMIRZAEV^BILOLIDDIN", help="the name put on the friend's image")
    args = ap.parse_args()
    ds = pydicom.dcmread(Path(args.source).expanduser())
    ds.PatientID, ds.PatientBirthDate = "DEMO-1", "20000101"
    for file, name in (("friend.dcm", "DEMO^FRIEND"), ("renamed.dcm", args.name)):
        ds.PatientName = name
        ds.save_as(Path(args.out) / file)
        print("saved", Path(args.out) / file)


if __name__ == "__main__":
    main()
