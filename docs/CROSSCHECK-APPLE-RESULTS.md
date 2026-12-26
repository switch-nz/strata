# Apple and Android disk images: comparison results

`tests/crosscheck_apple.py`; macOS 26.7.3, libmodi 20260902, img2simg and simg2img from android-sdk-libsparse-utils.

| Images | Checks | Agree | Differ |
|---|---|---|---|
| Android, made by img2simg | 9 | 9 | 0 |
| Android, read by simg2img | 30 | 30 | 0 |
| Android, split by simg2simg | 36 | 36 | 0 |
| Apple, encrypted by macOS | 50 | 50 | 0 |
| Apple, made and read by macOS | 37 | 37 | 0 |
| Apple, written and read by macOS | 25 | 25 | 0 |
| Apple, dfVFS sample read by libmodi | 7 | 7 | 0 |
