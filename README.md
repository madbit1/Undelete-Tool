# Undelete

A small NTFS undelete tool for Windows with a dark tkinter UI. It only **reads**
the source drive during scans - recovery is written to a different drive you choose.

## Features

- **Recover** - walks the NTFS Master File Table (`$MFT`) and lists deleted files
  with their original names, folders, timestamps and a recoverability state
  (`Possibly OK`, `Partly overwritten`, `Overwritten`, ...). Emptied Recycle Bin
  items get their original names back via the `$I` records.
- **Forensic deep scan** - optional raw signature carving over free space (per
  `$Bitmap`) for files the file table has already lost. Finds ZIP/JPG/PNG/PDF
  bodies with no name or folder.
- **Filters** - search text with `ext:jpg` / `size:>2GB` operators, file-type
  presets, location (whole drive / Recycle Bin / chosen folders) and
  Modified / Created / Deleted date ranges.
- **Still on disk** - find large or matching files that still exist on your drives.
- **Destroy** - secure deletion the other way: shred selected recoverable items
  (clusters *and* their MFT record slot), shred a whole folder, or wipe every
  user folder + free space on chosen drives. 1/3/7/35-pass overwrite strengths.

## Run

Double-click `undelete.bat` (launches via `pythonw` - no console window), or:

```
python undelete.pyw
```

It asks for administrator rights on startup - raw disk access requires them.
Windows + NTFS only; USB sticks and SD cards formatted FAT/exFAT are not supported.

## Files

- `undelete.pyw` - the whole app
- `undelete.bat` - double-click launcher (no console window)
- `test_undelete.py` - unit tests for the disk/parsing logic, run `python -m unittest -v`
- `requirements.txt` - notes that the app is standard-library only
- `LICENSE` - MIT

## Notes

- Recovery is best-effort and never guaranteed - `Overwritten` means the space
  has already been reused.
- Always recover to a **different** drive than the one being scanned.
- Raw writes need the volume locked/dismounted, so Destroy actions may fail on
  the drive Windows is running from; per-file errors are reported.
- Everything on the Destroy page is permanent. There is no undo.
