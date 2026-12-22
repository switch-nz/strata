# Image hash verification, cross-checked

Strata's `verify()` (engine/ewf.py, ewf2.py, ad1.py and `Ad1.verify`, aff4.py, RawImage.verify in ewf.py, and the
container readers that store no hash) and `info()["findings"]` against libewf's `ewfverify` on good and deliberately
damaged images. Rerun with `python tests/crosscheck_hashverify.py` (exit 1 on a disagreement that is not in its `KNOWN`
list; see the script's docstring for setup; point `STRATA_EWFTOOLS_DIR` at a libewf >= 2022 build for Ex01).

**Status.** The first run of this audit (kept below as the history in "Findings") found 8 gaps in EWF handling. All are
fixed in the engine: the table below is the current run (libewf 20260924 and 20140814, every scenario) with **no
disagreement left for any E01 or Ex01 scenario**; only one AFF4 format limit (a zeroed map) remains in `KNOWN`. Strata never
refuses to open a damaged EWF image for these defects: the damage is surfaced as an English entry in
`info()["findings"]`, and `verify()` returns those findings together with a single `verdict`.

## Reference tools

| tool | version | used for |
|---|---|---|
| ewfverify / ewfacquire (apt `ewf-tools`, Ubuntu 24.04) | 20140814 | E01 verdicts; writes every E01 flavour; cannot read Ex01 |
| ewfverify / ewfacquire (libewf built from the `libewf-python` 20260924 sdist, `--disable-python`) | 20260924 | primary E01 verdict; the only reference for Ex01; writes `-f encase7-v2` |
| pyewf (`libewf-python` wheel) | 20260924 | MD5 of everything libewf can read (second opinion on the computed hash) |
| md5sum / sha1sum / split (coreutils) | system | split raw |
| afflib-tools | installed, not used (it reads AFF, not AFF4) | |
| pyaff4 | 0.34, imports in a py3.13 venv after stubbing CryptoPlus | **not usable**: it rejects the containers tests/imagebuild_aff4.py writes (`StopIteration` while identifying the volume); dropped at the time box. AFF4 and AD1 are therefore checked against the known content the builders were given, not against a second reader |

The two ewfverify versions disagree on some damage (table2, descriptor checksums): both
verdicts are in the table, the first is the one the script judges against.

## Method

Each scenario damages a fresh copy of a base set in a temporary directory, then runs ewfverify
(MD5 run and `-d sha1` run, merged), pyewf, and Strata (`ewf.open_image`, `verify()`,
`info()["findings"]`). The acquired bytes' MD5 is known (raw file or builder input), so
"the data is intact" is a fact, not a guess. Base sets: `ewfacquire` E01 compressed (3 segments)
and uncompressed (3 segments), five other libewf formats (ewfx, encase5 empty-block, ftk, smart,
encase2), `ewfacquire -f encase7-v2` Ex01 (3 segments, both compressions), images from
tests/imagebuild_ewf.py / imagebuild_ewf2.py (including odd-sized media whose last chunk is short),
and one public image (dfVFS `test_data/ext2.E01`, sha256 pinned in the script).

Codes in the last column (full definitions in `judge()`):

* `FALSE_MATCH` md5/sha1 reported matching over bytes that are not the acquired bytes. **Never fired.**
* `SILENT` data wrong, no stored hash survives, no finding.
* `MISMATCH_UNFLAGGED` data wrong, the hash mismatch is the only sign.
* `MATCH_UNFLAGGED` / `MATCH_FLAGGED` bytes right, libewf refuses the image, Strata says match without findings / with findings but a `verdict` other than `verified_with_findings`.
* `NOHASH_UNFLAGGED` bytes right, libewf refuses, Strata reports "no stored hash" and no finding.
* `FALSE_ALARM` libewf verifies, Strata does not.
* `VERIFY_NE_READ` the hash `verify()` computed is not the hash of what `read_at()` serves.
* `BAD_VERDICT` `verify()` carries no `findings`/`verdict`, or the verdict does not follow from its own hashes and findings.

## Results

The table below is generated, not edited: `python tests/crosscheck_hashverify.py --markdown FILE` (with `STRATA_EWFTOOLS_DIR` pointing at a libewf >= 2022 build for the 2026 and Ex01 columns) writes it.

In the `Strata verify()` column the arrow shows the `verdict` field `verify()` now returns (`verified`, `verified_with_findings`, `mismatch`, `no_stored_hash`). The `findings` column is the number of findings after `verify()`'s full read.

Columns: ewfverify new / old verdict (`verified`, `no-stored`, `mismatch`, `failed` = hashes equal but errors reported,
`unreadable` = libewf refuses to open); pyewf MD5 vs Strata's computed MD5 (`=`, `differs`, `err` = pyewf could not
read it all); Strata's verify() flags; number of findings after verify; codes.

| scenario | ewfverify 2026 | ewfverify 2014 | pyewf md5 | Strata verify() | findings | codes | what was done |
|---|---|---|---|---|---|---|---|
| good_comp | verified | verified | = | md5_match=True sha1_match=True -> verified | 0 | - | ewfacquire, compressed, 3 segments, MD5+SHA1 |
| good_nocomp | verified | verified | = | md5_match=True sha1_match=True -> verified | 0 | - | ewfacquire, uncompressed, 3 segments |
| good_builder | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | tests/imagebuild_ewf.py, 3 segments |
| pub_dfvfs_ext2 | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | public dfVFS test_data/ext2.E01 (sha256 pinned), 1 segment |
| good_fmt_fast | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | ewfacquire -f ewfx -c fast, 1 segment |
| good_fmt_emptyblock | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | ewfacquire -f encase5 -c empty-block |
| good_fmt_ftk | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | ewfacquire -f ftk, uncompressed |
| good_fmt_smart | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | ewfacquire -f smart (.s01), compressed |
| good_fmt_encase2 | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | ewfacquire -f encase2 |
| good_random_smart_64 | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | ewfacquire -f smart -b 64, incompressible random data, 4 MiB in 1M segments |
| good_random_smart_128 | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | ewfacquire -f smart -b 128, incompressible random data, 4 MiB in 1M segments |
| good_random_smart_1024 | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | ewfacquire -f smart -b 1024, incompressible random data, 4 MiB in 1M segments |
| good_random_ewf_64 | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | ewfacquire -f ewf -b 64, incompressible random data, 4 MiB in 1M segments |
| good_random_ewf_128 | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | ewfacquire -f ewf -b 128, incompressible random data, 4 MiB in 1M segments |
| good_random_ewf_1024 | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | ewfacquire -f ewf -b 1024, incompressible random data, 4 MiB in 1M segments |
| good_odd_size_source | mismatch | mismatch | differs | md5_match=True sha1_match=True -> verified_with_findings | 2 | - | ewfacquire of a 1 MiB - 412 byte source (not a whole sector); stored hash covers every byte |
| short_tail_good | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | builder, 243 sectors: last chunk is 3 of 4 sectors |
| short_tail_flip_last_chunk | mismatch | mismatch | = | md5_match=False sha1_match=False -> mismatch | 1 | - | damage the (compressed) short last chunk |
| flip_compressed_chunk | mismatch | mismatch | = | md5_match=False sha1_match=False -> mismatch | 1 | - | flip a byte inside a compressed chunk |
| flip_compressed_trailer | failed | failed | = | md5_match=False sha1_match=False -> mismatch | 1 | - | flip last byte (zlib Adler-32) of a compressed chunk |
| flip_stored_chunk | mismatch | mismatch | differs | md5_match=False sha1_match=False -> mismatch | 1 | - | flip a byte inside an uncompressed chunk |
| flip_stored_chunk_builder | mismatch | mismatch | differs | md5_match=False sha1_match=False -> mismatch | 1 | - | same, builder image (odd chunks stored) |
| flip_stored_adler_only | failed | failed | differs | md5_match=True sha1_match=True -> verified_with_findings | 1 | - | only the Adler-32 of a stored chunk is wrong; data intact |
| zero_stored_chunk | mismatch | mismatch | = | md5_match=False sha1_match=False -> mismatch | 1 | - | zero an uncompressed chunk incl. its checksum |
| zero_compressed_chunk | mismatch | mismatch | = | md5_match=False sha1_match=False -> mismatch | 1 | - | zero a compressed chunk's bytes |
| flip_hash_md5 | unreadable | unreadable | err | md5_match=True sha1_match=True -> verified_with_findings | 2 | - | flip a byte of the MD5 in the 'hash' section (digest intact) |
| flip_digest_md5 | unreadable | unreadable | err | md5_match=False sha1_match=True -> mismatch | 2 | - | flip a byte of the MD5 in the 'digest' section (hash intact) |
| flip_digest_sha1 | unreadable | unreadable | err | md5_match=True sha1_match=False -> mismatch | 1 | - | flip a byte of the SHA1 in 'digest' |
| flip_all_stored_md5 | unreadable | unreadable | err | md5_match=False sha1_match=True -> mismatch | 2 | - | flip MD5 in both hash and digest |
| stale_hash_other_image | mismatch | mismatch | = | md5_match=False sha1_match=False -> mismatch | 0 | - | stored hashes replaced, checksums valid |
| bad_desc_sectors | unreadable | mismatch | err | md5_match=True sha1_match=True -> verified_with_findings | 1 | - | section descriptor CRC wrong on 'sectors' |
| bad_desc_table | unreadable | mismatch | err | md5_match=True sha1_match=True -> verified_with_findings | 1 | - | section descriptor CRC wrong on 'table' |
| bad_desc_hash | failed | failed | = | md5_match=True sha1_match=True -> verified_with_findings | 1 | - | section descriptor CRC wrong on 'hash' |
| bad_next_pointer | unreadable | mismatch | err | md5_match=False sha1_match=False -> mismatch | 4 | - | next-section pointer of 'sectors' points past EOF |
| bad_volume_crc | unreadable | unreadable | err | md5_match=True sha1_match=True -> verified_with_findings | 1 | - | volume section body CRC wrong |
| volume_sectors_minus | unreadable | unreadable | err | md5_match=True sha1_match=True -> verified_with_findings | 4 | - | volume declares 64 sectors fewer |
| volume_sectors_plus | unreadable | unreadable | err | md5_match=True sha1_match=True -> verified_with_findings | 4 | - | volume declares 64 sectors more |
| table_entry_flip | failed | mismatch | = | md5_match=True sha1_match=True -> verified_with_findings | 3 | - | table entry flipped, table2 intact, CRC stale |
| table_entry_flip_fixed_crc | unreadable | mismatch | err | md5_match=False sha1_match=False -> mismatch | 4 | - | table entry flipped, table CRC fixed, table2 intact |
| table2_entry_flip | failed | verified | = | md5_match=True sha1_match=True -> verified_with_findings | 2 | - | table2 backup damaged, table intact |
| table_both_zero | unreadable | mismatch | err | md5_match=False sha1_match=False -> mismatch | 126 | - | table and table2 entries zeroed |
| table_count_minus | unreadable | mismatch | err | md5_match=False sha1_match=False -> mismatch | 2 | - | entry count -1 in table and table2, CRC fixed |
| swap_chunk_entries | unreadable | mismatch | err | md5_match=False sha1_match=False -> mismatch | 1 | - | two chunk table entries swapped (both tables, CRCs valid) |
| truncate_last_half | unreadable | failed | err | md5_match=False sha1_match=False -> no_stored_hash | 4 | - | last segment cut to half |
| truncate_before_hash | failed | failed | = | md5_match=False sha1_match=False -> no_stored_hash | 2 | - | last segment cut where digest/hash begin |
| truncate_in_hash | unreadable | unreadable | err | md5_match=True sha1_match=True -> verified_with_findings | 4 | - | last segment cut inside the hash section |
| truncate_first_in_sectors | unreadable | failed | err | md5_match=False sha1_match=False -> mismatch | 4 | - | FIRST segment cut inside its sectors |
| delete_middle | unreadable | failed | err | md5_match=False sha1_match=False -> mismatch | 3 | - | E02 deleted from E01..E03 |
| delete_last | unreadable | failed | err | md5_match=False sha1_match=False -> no_stored_hash | 3 | - | E03 (with hashes) deleted |
| delete_first | unreadable | unreadable | err | md5_match=False sha1_match=False -> mismatch | 3 | - | E01 deleted; open E02 |
| delete_middle_nocomp | unreadable | failed | err | md5_match=False sha1_match=False -> mismatch | 3 | - | E02 deleted from uncompressed set |
| swap_segments | verified | verified | = | md5_match=True sha1_match=True -> verified_with_findings | 2 | - | E02 and E03 contents swapped |
| rename_gap | unreadable | failed | err | md5_match=True sha1_match=True -> verified_with_findings | 2 | - | E02->E03, E03->E04: gap at E02 |
| duplicate_segment | unreadable | failed | err | md5_match=False sha1_match=False -> no_stored_hash | 4 | - | E03 replaced with a copy of E02 |
| segnum_wrong | unreadable | unreadable | err | md5_match=False sha1_match=False -> mismatch | 5 | - | E02's header says segment 7 |
| bad_signature_seg2 | unreadable | unreadable | err | refused | - | - | E02 file signature destroyed |
| append_junk_last | verified | verified | = | md5_match=True sha1_match=True -> verified | 0 | - | junk after 'done' of last segment |
| append_junk_first | verified | verified | = | md5_match=True sha1_match=True -> verified | 0 | - | junk after 'next' of first segment |
| no_stored_hash | no-stored | no-stored | = | md5_match=False sha1_match=False -> no_stored_hash | 0 | - | digest and hash sections renamed away |
| no_hash_only_digest | verified | verified | = | md5_match=True sha1_match=True -> verified | 0 | - | only 'hash' section removed |
| no_digest_only_hash | verified | verified | = | md5_match=True sha1_match=False -> verified | 0 | - | only 'digest' section removed |
| stored_hash_zeroed | unreadable | unreadable | err | md5_match=False sha1_match=False -> no_stored_hash | 5 | - | hash and digest bodies all zero |
| header_flip | unreadable | unreadable | err | md5_match=True sha1_match=True -> verified_with_findings | 1 | - | byte flipped in compressed header section |
| ex_short_tail_good | verified | - | = | md5_match=True sha1_match=True -> verified | 0 | - | builder, last chunk 3 of 4 sectors |
| ex_short_tail_flip_last_chunk | mismatch | - | = | md5_match=False sha1_match=False -> mismatch | 1 | - | damage the short last chunk |
| ex_good_comp | verified | - | = | md5_match=True sha1_match=True -> verified | 0 | - | ewfacquire 2026 -f encase7-v2, compressed, 3 segments |
| ex_good_nocomp | verified | - | = | md5_match=True sha1_match=True -> verified | 0 | - | ewfacquire -f encase7-v2, uncompressed |
| ex_good_builder | verified | - | = | md5_match=True sha1_match=True -> verified | 0 | - | tests/imagebuild_ewf2.py, MD5+SHA1 |
| ex_flip_compressed_chunk | mismatch | - | = | md5_match=False sha1_match=False -> mismatch | 1 | - | flip a byte inside a compressed chunk |
| ex_flip_stored_chunk | mismatch | - | differs | md5_match=False sha1_match=False -> mismatch | 1 | - | flip a byte inside a stored chunk |
| ex_flip_stored_adler_only | failed | - | differs | md5_match=True sha1_match=True -> verified_with_findings | 1 | - | only a stored chunk's Adler-32 wrong |
| ex_zero_stored_chunk | mismatch | - | = | md5_match=False sha1_match=False -> mismatch | 1 | - | zero a stored chunk |
| ex_zero_compressed_chunk | mismatch | - | = | md5_match=False sha1_match=False -> mismatch | 1 | - | zero a compressed chunk |
| ex_flip_md5 | unreadable | - | err | md5_match=False sha1_match=True -> mismatch | 1 | - | flip a byte of the stored MD5 (section Adler-32 stale) |
| ex_flip_sha1 | unreadable | - | err | md5_match=True sha1_match=False -> mismatch | 1 | - | flip a byte of the stored SHA1 (section Adler-32 stale) |
| ex_flip_both_hashes | unreadable | - | err | md5_match=False sha1_match=False -> mismatch | 2 | - | flip both stored hashes |
| ex_stale_hashes | mismatch | - | = | md5_match=False sha1_match=False -> mismatch | 0 | - | stored hashes replaced, checksums valid |
| ex_bad_desc_sectors | failed | - | = | md5_match=True sha1_match=True -> verified_with_findings | 1 | - | section descriptor Adler-32 wrong on 'sectors' |
| ex_bad_desc_table | unreadable | - | err | md5_match=True sha1_match=True -> verified_with_findings | 1 | - | section descriptor Adler-32 wrong on 'table' |
| ex_bad_desc_md5 | unreadable | - | err | md5_match=True sha1_match=True -> verified_with_findings | 1 | - | section descriptor Adler-32 wrong on MD5 section |
| ex_table_entry_flip | mismatch | - | = | md5_match=False sha1_match=False -> mismatch | 2 | - | table entry flipped, Adler-32 stale |
| ex_table_entry_flip_fixed | mismatch | - | = | md5_match=False sha1_match=False -> mismatch | 1 | - | table entry flipped, Adler-32 fixed |
| ex_table_flags_flip | mismatch | - | = | md5_match=False sha1_match=False -> mismatch | 1 | - | a stored chunk's table flags changed to compressed |
| ex_truncate_last_half | unreadable | - | err | md5_match=False sha1_match=False -> no_stored_hash | 5 | - | last segment cut to half |
| ex_truncate_before_hash | failed | - | = | md5_match=False sha1_match=False -> no_stored_hash | 1 | - | last segment cut where MD5/SHA1 sections begin |
| ex_truncate_first_in_sectors | unreadable | - | err | md5_match=False sha1_match=False -> mismatch | 5 | - | FIRST segment cut inside its sectors |
| ex_delete_middle | unreadable | - | err | md5_match=False sha1_match=False -> mismatch | 2 | - | Ex02 deleted from Ex01..Ex03 |
| ex_delete_last | unreadable | - | err | md5_match=False sha1_match=False -> no_stored_hash | 3 | - | Ex03 (with hashes) deleted |
| ex_delete_first | unreadable | - | err | md5_match=False sha1_match=False -> mismatch | 2 | - | Ex01 deleted; open Ex02 |
| ex_swap_segments | verified | - | = | md5_match=True sha1_match=True -> verified_with_findings | 2 | - | Ex02 and Ex03 contents swapped |
| ex_rename_gap | unreadable | - | err | md5_match=True sha1_match=True -> verified_with_findings | 2 | - | Ex02->Ex03, Ex03->Ex04: gap at Ex02 |
| ex_duplicate_segment | unreadable | - | err | md5_match=False sha1_match=False -> no_stored_hash | 6 | - | Ex03 replaced with a copy of Ex02 |
| ex_segnum_wrong | unreadable | - | err | md5_match=True sha1_match=True -> verified_with_findings | 4 | - | Ex02's header says segment 7 |
| ex_other_set_id | unreadable | - | err | md5_match=True sha1_match=True -> verified_with_findings | 1 | - | Ex02 carries another acquisition's segment-set GUID |
| ex_append_junk_last | unreadable | - | err | refused | - | - | junk after 'done' of last segment |
| ex_no_stored_hash | no-stored | - | = | md5_match=False sha1_match=False -> no_stored_hash | 0 | - | MD5/SHA1 sections retyped to an unknown type |
| ex_stored_hash_zeroed | unreadable | - | err | md5_match=False sha1_match=False -> no_stored_hash | 4 | - | MD5/SHA1 section bodies all zero |
| raw_single | md5sum | - | - | md5_match=None sha1_match=None -> no_stored_hash | 0 | - | one raw file |
| raw_split_ftk | md5sum | - | - | md5_match=None sha1_match=None -> no_stored_hash | 0 | - | split raw .001 .. .003 |
| raw_split_alpha | md5sum | - | - | md5_match=None sha1_match=None -> no_stored_hash | 0 | - | split raw .aa .. .ac (GNU split) |
| raw_split_guymager | md5sum | - | - | md5_match=None sha1_match=None -> no_stored_hash | 0 | - | split raw .0000 .. .0002 |
| raw_split_missing_middle | md5sum | - | - | md5_match=None sha1_match=None -> no_stored_hash | 1 | - | .002 deleted |
| raw_split_missing_first | md5sum | - | - | md5_match=None sha1_match=None -> no_stored_hash | 1 | - | .001 deleted (open .002) |
| raw_split_short_middle | md5sum | - | - | md5_match=None sha1_match=None -> no_stored_hash | 1 | - | .002 4 KiB short |
| raw_split_short_last | md5sum | - | - | md5_match=None sha1_match=None -> no_stored_hash | 0 | - | last piece 4 KiB short |
| raw_split_flip | md5sum | - | - | md5_match=None sha1_match=None -> no_stored_hash | 0 | - | byte flipped inside .002 |
| raw_split_extra_piece | md5sum | - | - | md5_match=None sha1_match=None -> no_stored_hash | 1 | - | 1000-byte piece after the last |
| raw_split_swapped | md5sum | - | - | md5_match=None sha1_match=None -> no_stored_hash | 0 | - | .001 and .002 swapped |
| ad1_good | known-content | - | - | big.bin md5_ok=True sha1_ok=True -> no_stored_hash | 1 | - | builder image, per-file MD5+SHA1 in metadata |
| ad1_flip_chunk | known-content | - | - | big.bin md5_ok=False sha1_ok=False -> no_stored_hash | 1 | - | flip a byte inside a compressed chunk of big.bin |
| ad1_valid_zlib_wrong_data | known-content | - | - | big.bin md5_ok=False sha1_ok=False -> no_stored_hash | 1 | - | chunk replaced by a valid zlib stream of other bytes |
| ad1_zero_chunk | known-content | - | - | big.bin md5_ok=False sha1_ok=False -> no_stored_hash | 1 | - | chunk bytes zeroed |
| ad1_empty_chunk | known-content | - | - | big.bin md5_ok=False sha1_ok=False -> no_stored_hash | 1 | - | chunk stored with zero length |
| ad1_truncated_chunk | known-content | - | - | big.bin md5_ok=False sha1_ok=False -> no_stored_hash | 1 | - | last chunk cut short |
| ad1_flip_stored_md5 | known-content | - | - | big.bin md5_ok=False sha1_ok=True -> no_stored_hash | 1 | - | stored MD5 of big.bin altered in metadata (data intact) |
| ad1_flip_stored_sha1 | known-content | - | - | big.bin md5_ok=True sha1_ok=False -> no_stored_hash | 1 | - | stored SHA1 of big.bin altered in metadata (data intact) |
| ad1_truncate_file | known-content | - | - | refused | - | - | container truncated inside the big.bin chunks |
| aff4_good | known-content | - | - | md5_match=True sha1_match=True -> verified | 0 | - | DiskImage->Map->ImageStream, MD5+SHA1 stored |
| aff4_flip_compressed | known-content | - | - | md5_match=False sha1_match=False -> mismatch | 2 | - | flip a byte inside a compressed chunk |
| aff4_flip_uncompressed | known-content | - | - | md5_match=False sha1_match=False -> mismatch | 1 | - | flip a byte in an uncompressed (stored) chunk |
| aff4_zero_bevy | known-content | - | - | md5_match=False sha1_match=False -> mismatch | 5 | - | first bevy zeroed |
| aff4_index_stored_len_flip | known-content | - | - | md5_match=True sha1_match=True -> verified | 1 | - | first bevy index: stored-length field altered |
| aff4_map_zeroed | known-content | - | - | md5_match=False sha1_match=False -> mismatch | 0 | MISMATCH_UNFLAGGED | map member zeroed (all ranges lost) |
| aff4_stored_md5_wrong | known-content | - | - | md5_match=False sha1_match=True -> mismatch | 0 | - | stored MD5 wrong, SHA1 right |
| aff4_stored_md5_other_sha_ok | known-content | - | - | md5_match=False sha1_match=True -> mismatch | 0 | - | stored MD5 of something else, SHA1 right |
| aff4_no_hash | known-content | - | - | md5_match=False sha1_match=False -> no_stored_hash | 0 | - | no aff4:hash at all |
| aff4_bare_stream | known-content | - | - | md5_match=False sha1_match=False -> no_stored_hash | 0 | - | bare ImageStream (no stored hash possible) |
| aff4_truncated_half | known-content | - | - | refused | - | - | file cut in half (central directory lost) |
| aff4_junk_after_eocd | known-content | - | - | md5_match=True sha1_match=True -> verified | 0 | - | junk appended after the zip end record |

(`md5_match=False sha1_match=True` means a stored MD5 that does not match; a caller has to combine the two flags itself.)

## Findings

The first eight items were found by the first run of this audit (every one fixed since; what the engine does now is
stated per item). Items 9-11 are unchanged.

Found later by independent review, each fixed with a regression test and a crosscheck scenario where the images can be
made: SMART (`.s01`) and EWF-S01 (`-f ewf`) tables keep chunk data inline with no `sectors` section, so the last chunk of
a table was cut at the nominal chunk size and an incompressible chunk read as zeros (`good_random_*`: random data, three
sectors-per-chunk values, both formats, several segments); segment names past `.EZZ` (`.FAA` is segment 776) and a lone
renamed file no longer raise name findings; a damaged segment number no longer builds a list of every missing number;
`ewfacquire` of a source that is not a whole number of sectors stores a hash over every byte, which libewf calls a mismatch
and Strata reports as `verified_with_findings` with a finding saying the hash covers bytes beyond the declared size
(`good_odd_size_source`, and `volume_sectors_minus`, where the volume declares fewer sectors than the chunks hold); findings
for table and descriptor checksums now name their segment so they no longer merge across segments.

1. **Segment sets were not validated (EWF1 and Ex01). Fixed.** EWF1 segments are now ordered by the u16 segment number in
   each file header (offset 9), not by file name. Findings: a missing number (gap), a number claimed by two files (only one is
   read), a file whose name and header number disagree, a last segment not ending in a `done` section (and a non-final one not
   ending in `next`), the chunk count in the tables against the volume's declared chunk count and against ceil(size/chunk
   size), the declared chunk count against the sector count. When one stretch of segments is missing and the volume's chunk
   count (which agrees with the sector count) and the `done` section make it certain how many chunks it held, those chunks read as
   zeros and every later chunk stays at its true offset (`delete_middle`, `delete_first`; the `data` section (a copy of the volume) in segment 2 onwards
   section supplies the geometry). Otherwise it is reported and the chunks after the gap are NOT at their true offsets (said so in
   the finding). Swapped file names now verify, as in libewf, with the name/number findings. Ex01 chunk numbers are absolute, so
   data always lands correctly; findings are added for a missing tail (last chunk + 1 against the size's chunk total), a wrong or
   duplicated segment number, a gap in the numbers, a segment with a different set GUID (against the majority), and a segment
   whose last section is not `next` / `done`.
2. **verify() returned match while findings said damaged. Fixed.** Every `verify()` that returns computed/stored/match
   now also returns `findings` (a copy of the image's findings after the full read) and `verdict`: `verified` (every stored hash
   matches and no findings), `verified_with_findings`, `mismatch`, `no_stored_hash`. All earlier keys are unchanged. Done in
   EWF1, Ex01, AFF4, AD1 (container `verify()` and per-file `Ad1.verify`), raw/split raw and the readers that store no hash
   (VHD, VHDX, VMDK, VDI, QCOW2, DMG, logical, RAID); the shared helper is engine/verdict.py. The server/UI callers
   (`/api/verify`, the toast) still need to show them; that code is outside this change.
3. **Section body checksums were not checked. Fixed.** The Adler-32 of the volume/data (and SMART volume), hash and digest sections, the
   table entries footer (EWF1 and Ex01), and Ex01 MD5/SHA1 sections are checked; `table` is compared with `table2` and when
   the table fails its checksum and table2 passes, table2's offsets are used (the data then verifies); the declared sector count
   is compared with the chunk tables; a header section that fails zlib's check is reported even when `header2` supplied the
   details.
4. **A zeroed or truncated stored hash read as "never stored". Fixed.** An all-zero stored MD5 (or SHA1 where it cannot be
   legitimate) and a hash/digest section cut off by the file or its declared size each produce a finding and are treated as no
   stored hash for matching. A `hash` MD5 that disagrees with the `digest` MD5 is a finding (the digest value is used).
5. **Chunks were not clamped. Fixed.** Every chunk is cut or zero-padded to the length the image expects of it (the short last
   chunk included; a failed compressed chunk is zero-filled to that length, not to the chunk size), each with a finding.
   `verify()` now hashes exactly what `read_at(0..size)` serves, so its hash is the hash of the image as read (and equals
   libewf's whenever libewf can read the same bytes; a stored chunk with a failed Adler-32 still serves the stored bytes where
   libewf zero-fills it, so the hashes of those differ but both are mismatches). If fewer bytes than `size` can be read, a
   finding says so.
6. **Findings were duplicated and appeared only on the first read. Partly fixed.** Findings are recorded once (a chunk read twice, or a second
   `verify()`, adds nothing). Per-chunk findings still appear when a chunk is first read, so `verify()` (a full read) is what makes
   `info()["findings"]` complete; structural findings are there from open.
7. **Missing data.** EWF1 now behaves like Ex01 for a placeable segment gap (zeros plus a finding). A missing tail is not padded:
   reads past the last chunk are short and `verify()` says how many bytes were hashed.
8. **API shape. Done**: see item 2.

9. **Raw / split raw.** Computed MD5/SHA1 equal md5sum/sha1sum of the concatenation in every complete set (.001, .aa, .0000, single).
   Missing middle/first piece, a short middle piece and an extra piece each give a finding; a short **last** piece, a flipped
   byte and swapped pieces cannot be known from raw (no stored hash) and md5sum gives the same answer.

10. **AD1** (`Ad1.verify`, per file, against the builder's known content): every chunk damage (flip, valid-zlib-wrong-data, zeroed,
    empty, truncated) gives `md5_ok False` and `sha1_ok False`; a wrong stored MD5 or SHA1 alone gives only that flag False; no false OK.
    `Ad1Image.verify()` (ad1.py:479) is just the container's MD5/SHA1 with `md5_match None`, and equals md5sum of the .ad1 file.
    A truncated container is refused.

11. **AFF4** (against builder content): no false match. A flipped *uncompressed* chunk was only caught by the image hash until 0.14.1,
    which checks each bevy (block of chunks) against the CRC-32 recorded for it in the AFF4 file and reports it. A zeroed map reads as the gap pattern with no finding (aff4.py:684-705; only the stored hash notices). A wrong stored
    MD5 with right SHA1 gives `md5_match False sha1_match True`. A truncated file is refused; junk after the zip end record is accepted.

No case was found where Strata reports a match (md5_match and sha1_match True) over bytes that differ from the acquired bytes
(`FALSE_MATCH` never fired). Every "match" row has the right computed hash; the problems are what surrounds it.

## Not done

pyaff4 as an AFF4 reference; AD1 multi-segment and AD1 reference tool; Ex01 bzip2/encrypted/pattern-fill damage; `ewfacquirestream`
and L01/Lx01; E01 images with `xhash` (the `-f ewfx` image is only tested undamaged); damage scenarios on the public image; images over 2 GiB (segment
number letters .EAA, past .E99); compare against Autopsy/FTK; the script was written for Python 3.8 syntax; the engine and the EWF tests were compiled and run on 3.8.20 as well as 3.13.
