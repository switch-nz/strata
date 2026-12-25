# Apple and Android disk images: comparison results

`tests/crosscheck_apple.py`; libmodi 20260902, img2simg and simg2img from android-sdk-libsparse-utils.

| Images | Checks | Agree | Differ |
|---|---|---|---|
| Android, made by img2simg | 9 | 9 | 0 |
| Android, read by simg2img | 30 | 30 | 0 |
| Apple, dfVFS sample read by libmodi | 7 | 7 | 0 |
