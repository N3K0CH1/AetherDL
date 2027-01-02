use super::*;
use tempfile::tempdir;
use zip::write::SimpleFileOptions;

#[test]
fn detect_encryption_headers_zip_rar4_rar5_7z() {
    // ZIP LFH with bit 0 (encrypted)
    let mut zip_enc = vec![0u8; 40];
    zip_enc[0..4].copy_from_slice(b"PK\x03\x04");
    zip_enc[6..8].copy_from_slice(&0x0001u16.to_le_bytes());
    assert_eq!(detect_archive_encryption(&zip_enc, &[], 40), Some(true));

    // ZIP LFH unencrypted non-dir file
    let mut zip_plain = vec![0u8; 40];
    zip_plain[0..4].copy_from_slice(b"PK\x03\x04");
    zip_plain[26..28].copy_from_slice(&5u16.to_le_bytes()); // fn_len = 5
    zip_plain[30..35].copy_from_slice(b"a.txt");
    assert_eq!(detect_archive_encryption(&zip_plain, &[], 40), Some(false));

    // RAR4 MHD_PASSWORD (0x73 with flag 0x0080)
    let mut rar4_enc = b"Rar!\x1a\x07\x00".to_vec();
    rar4_enc.extend_from_slice(&[0x00, 0x00, 0x73, 0x80, 0x00, 0x0d, 0x00, 0, 0, 0, 0, 0, 0]);
    assert_eq!(detect_archive_encryption(&rar4_enc, &[], 20), Some(true));

    // RAR5 header encryption (head_type == 4)
    let mut rar5_enc = b"Rar!\x1a\x07\x01\x00".to_vec();
    rar5_enc.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x04, 0x04, 0x00, 0x00, 0x00]);
    assert_eq!(detect_archive_encryption(&rar5_enc, &[], 17), Some(true));

    // 7z with kEncodedHeader (0x17) containing 7zAES coder `06 F1 07 01`
    let mut sz = vec![0u8; 48];
    sz[0..6].copy_from_slice(b"7z\xbc\xaf\x27\x1c");
    sz[12..20].copy_from_slice(&0u64.to_le_bytes()); // next_offset = 0 -> hdr at byte 32
    sz[20..28].copy_from_slice(&12u64.to_le_bytes()); // next_size = 12
    sz[32] = 0x17; // kEncodedHeader
    sz[34] = 0x24; // coder flags: id_size = 4
    sz[35..39].copy_from_slice(&[0x06, 0xF1, 0x07, 0x01]);
    assert_eq!(detect_archive_encryption(&sz, &[], 48), Some(true));
}

#[test]
fn zip_slip_ads_and_windows_sanitization_work_cleanly() {
    let dir = tempdir().unwrap();
    // Traversal, absolute paths, NUL bytes, drive letters & ADS MUST stay strictly rejected!
    assert!(validate_archive_member_path("../evil.txt", dir.path()).is_err());
    assert!(validate_archive_member_path("/etc/passwd", dir.path()).is_err());
    assert!(validate_archive_member_path("foo/../../bar", dir.path()).is_err());
    assert!(validate_archive_member_path("good.txt:Zone.Identifier", dir.path()).is_err());
    assert!(validate_archive_member_path("C:evil.exe", dir.path()).is_err());
    assert!(validate_archive_member_path("bad\0name.txt", dir.path()).is_err());
    assert!(validate_archive_member_path("sub/good_file.txt", dir.path()).is_ok());

    // Windows-illegal characters, trailing dots/spaces, and reserved stems are cleanly sanitized
    // rather than failing benign Linux-authored archives!
    assert_eq!(
        sanitize_archive_member_path("sub/CON.txt", dir.path(), true).unwrap(),
        PathBuf::from("sub/_CON.txt")
    );
    assert_eq!(
        sanitize_archive_member_path("sub/AUX", dir.path(), true).unwrap(),
        PathBuf::from("sub/_AUX")
    );
    assert_eq!(
        sanitize_archive_member_path("sub/NUL.tar.gz", dir.path(), true).unwrap(),
        PathBuf::from("sub/_NUL.tar.gz")
    );
    assert_eq!(
        sanitize_archive_member_path("dir/a<b>c\"d|e?f*g . ", dir.path(), true).unwrap(),
        PathBuf::from("dir/a_b_c_d_e_f_g")
    );
    // External CLI pre-listing remains strict on reserved device stems
    assert!(validate_cli_archive_member_path("sub/CON.txt", dir.path()).is_err());
}

#[test]
fn native_zip_extraction_and_zip_slip_blocking() {
    let dir = tempdir().unwrap();
    let good_zip = dir.path().join("bundle.zip");
    {
        let f = File::create(&good_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("hello/world.txt", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"AetherDL-ZIP-OK").unwrap();
        zw.finish().unwrap();
    }
    assert_eq!(detect_archive_file_encryption(&good_zip), Some(false));
    let out = extract_archive(
        &good_zip,
        &ExtractOptions {
            disable_external_tools: true,
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        fs::read_to_string(out.join("hello/world.txt")).unwrap(),
        "AetherDL-ZIP-OK"
    );

    // Malicious zip-slip archive MUST be rejected
    let evil_zip = dir.path().join("evil.zip");
    {
        let f = File::create(&evil_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("../escape.txt", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"pwned").unwrap();
        zw.finish().unwrap();
    }
    let err = extract_archive(
        &evil_zip,
        &ExtractOptions {
            disable_external_tools: true,
            ..Default::default()
        },
    );
    assert!(matches!(err, Err(ArchiveError::UnsafePath(_))));
    assert!(!dir.path().join("escape.txt").exists());
}

#[test]
fn native_7z_and_tar_gz_and_split_join_extraction() {
    let dir = tempdir().unwrap();

    // 1. Native 7z creation + extraction
    let src_dir = dir.path().join("src7z");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("payload.txt"), b"native-7z-payload").unwrap();
    let sz_path = dir.path().join("sample.7z");
    sevenz_rust2::compress_to_path(&src_dir, &sz_path).unwrap();
    assert_eq!(detect_archive_file_encryption(&sz_path), Some(false));
    let out7z = extract_archive(
        &sz_path,
        &ExtractOptions {
            disable_external_tools: true,
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        fs::read_to_string(out7z.join("payload.txt")).unwrap(),
        "native-7z-payload"
    );

    // 2. Native .tar.gz + byte-split .tar.gz.001 / .002 joiner
    let tgz_bytes = {
        let mut gz_buf = Vec::new();
        {
            let enc = flate2::write::GzEncoder::new(&mut gz_buf, flate2::Compression::fast());
            let mut tb = tar::Builder::new(enc);
            let data = b"split-tar-gz-ok";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(data.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            tb.append_data(&mut hdr, "inner/ok.txt", &data[..]).unwrap();
            let enc = tb.into_inner().unwrap();
            enc.finish().unwrap();
        }
        gz_buf
    };
    let half = tgz_bytes.len() / 2;
    let v1 = dir.path().join("pkg.tar.gz.001");
    let v2 = dir.path().join("pkg.tar.gz.002");
    fs::write(&v1, &tgz_bytes[..half]).unwrap();
    fs::write(&v2, &tgz_bytes[half..]).unwrap();
    assert_eq!(
        split_archive_info("pkg.tar.gz.001").unwrap().volume_number,
        1
    );
    assert_eq!(
        split_archive_info("pkg.tar.gz.002").unwrap().volume_number,
        2
    );
    // Volume 2 returns Ok(None)
    assert!(
        extract_archive(&v2, &ExtractOptions::default())
            .unwrap()
            .is_none()
    );
    let out_split = extract_archive(
        &v1,
        &ExtractOptions {
            disable_external_tools: true,
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        fs::read_to_string(out_split.join("inner/ok.txt")).unwrap(),
        "split-tar-gz-ok"
    );
}

#[test]
fn sevenz_overflow_header_offset_does_not_panic() {
    let dir = tempdir().unwrap();
    let bad_7z = dir.path().join("overflow.7z");
    let mut data = vec![0u8; 64];
    data[0..6].copy_from_slice(b"7z\xbc\xaf\x27\x1c");
    data[12..20].copy_from_slice(&u64::MAX.to_le_bytes()); // next_offset = u64::MAX
    data[20..28].copy_from_slice(&16u64.to_le_bytes()); // next_size = 16
    fs::write(&bad_7z, &data).unwrap();
    assert_eq!(detect_archive_encryption(&data, &[], 64), None);
    assert_eq!(detect_archive_file_encryption(&bad_7z), None);
}

fn test_budget() -> ArchiveBudget {
    ArchiveBudget::for_archive(1024)
}

#[test]
fn external_cli_prelisting_validators_block_symlinks_reparse_zipslip_and_globs() {
    let dir = tempdir().unwrap();

    // 7z -slt listing: safe entry passes
    let ok_7z = "----------\nPath = sub/readme.txt\nSize = 12\nAttributes = -rw-r--r--\n";
    assert!(validate_7z_slt_listing(ok_7z, dir.path(), test_budget()).is_ok());

    // 7z -slt listing: Symbolic Link / POSIX `l` mode / Win32 `L` reparse / zip-slip rejected
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nPath = link\nSymbolic Link = /etc/passwd\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nPath = link\nAttributes = lrwxrwxrwx\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nPath = junc\nAttributes = DL\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nPath = ../escape.txt\nAttributes = -rw-r--r--\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));

    // unrar vt listing: safe passes, Symlink/Target/zip-slip rejected
    let ok_unrar = "        Name: sub/file.bin\n        Type: File\n        Size: 12\n  Attributes: -rw-r--r--\n";
    assert!(
        validate_unrar_vt_listing(ok_unrar, dir.path(), test_budget())
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        validate_unrar_vt_listing(
            "        Name: lnk\n        Type: Symlink\n      Target: /etc/shadow\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_unrar_vt_listing(
            "        Name: ../evil\n        Type: File\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));

    // unzip -Z listing & glob wildcard guard
    assert!(has_unzip_glob_wildcards("/tmp/[evil]*.zip"));
    assert!(!has_unzip_glob_wildcards("/tmp/normal_file.zip"));
    assert!(matches!(
        validate_unzip_zipinfo_listing(
            "lrwxrwxrwx  3.0 unx 7 tx stor 26-Dec-23 15:00 lnk\n",
            "lnk\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));

    // safe_cli_archive_path neutralizes leading `-` and `@`
    assert!(
        safe_cli_archive_path(Path::new("@listfile.7z"))
            .unwrap()
            .starts_with('.')
    );
    assert!(
        safe_cli_archive_path(Path::new("-switch.rar"))
            .unwrap()
            .starts_with('.')
    );

    // unrar-free explicitly rejected
    let err = run_unrar_cli(
        Path::new("/usr/bin/unrar-free"),
        Path::new("a.rar"),
        dir.path(),
        "",
        &None,
        test_budget(),
    );
    assert!(matches!(err, Err(ArchiveError::ToolMissing(_))));
}

#[test]
fn archive_attr_and_listing_hardening_blocks_combined_symlinks_newlines_and_allows_comments() {
    let dir = tempdir().unwrap();

    // 1. Combined Win+POSIX symlink/device tokens MUST be blocked
    for bad in [
        "A_lrwxrwxrwx",
        "_lrwxrwxrwx",
        "A_crw-rw----",
        "A_brw-rw----",
        "A_prw-r--r--",
        "DL_-rw-r--r--",
        "L_drwxr-xr-x",
        "lrwxrwxrwx",
        "crw-rw----",
        "brw-rw----",
        "prw-r--r--",
        "DL",
        "....L",
        "L",
    ] {
        assert!(
            is_unsafe_archive_attrs(bad),
            "must reject unsafe attr: {bad}"
        );
    }

    // Safe attributes and English prose words MUST NEVER false-trigger
    for ok in [
        "A_-rw-r--r--",
        "D_drwxr-xr-x",
        "A -rw-r--r--",
        "-rw-r--r--",
        "drwxr-xr-x",
        "D....",
        "....A",
        "License",
        "Linux",
        "AetherDL",
        "local",
        "links",
    ] {
        assert!(
            !is_unsafe_archive_attrs(ok),
            "must not false-positive on: {ok}"
        );
    }

    // 2. 7z -slt: combined `A_lrwxrwxrwx`, embedded newline filename, and trailing-space traversal
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nPath = sym\nAttributes = A_lrwxrwxrwx\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nPath = safe\n../../escape.txt\nSize = 5\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nPath = sub/CON \nSize = 5\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    // Empty value with `" = "` on optional fields still passes cleanly
    assert!(
        validate_7z_slt_listing(
            "----------\nPath = ok.txt\nSize = 5\nPacked Size = \nAttributes = A_-rw-r--r--\n",
            dir.path(),
            test_budget()
        )
        .is_ok()
    );

    // 3. unrar vt: embedded newline continuation after Name: rejected; banner/prose allowed
    assert!(matches!(
        validate_unrar_vt_listing(
            "        Name: safe\n../../escape.txt\n        Type: File\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_unrar_vt_listing(
            "        Name: safe\n\n../../escape.txt\n        Type: File\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    let ok_unrar_with_banner = "\
UNRAR 7.30 freeware      Copyright (c) 1993-2026 Alexander Roshal\n\
\n\
Archive: Linux-AetherDL-License.rar\n\
Details: RAR 5\n\
\n\
    Name: docs/readme.txt\n\
    Type: File\n\
    Size: 42\n\
  Attributes: -rw-r--r--\n";
    assert!(
        validate_unrar_vt_listing(ok_unrar_with_banner, dir.path(), test_budget())
            .unwrap()
            .is_some()
    );

    // 4. unzip -Z: archive comments with prose words allowed; tabular symlink/device entries blocked
    let ok_zipinfo = "\
Archive:  Linux-AetherDL.zip\n\
Zip file size: 512 bytes, number of entries: 2\n\
License: GPL-3.0-or-later\n\
Linux build by AetherDL\n\
LICENSE ALL LOCAL\n\
-rw-r--r--  3.0 unx       10 tx stor 26-Dec-23 15:00 readme.txt\n\
-rw-a--     2.0 fat       20 t- defN 26-Dec-23 15:00 win.txt\n\
2 files, 30 bytes uncompressed, 30 bytes compressed:  0.0%\n";
    assert!(
        validate_unzip_zipinfo_listing(
            ok_zipinfo,
            "readme.txt\nwin.txt\n",
            dir.path(),
            test_budget()
        )
        .is_ok()
    );
    assert!(matches!(
        validate_unzip_zipinfo_listing(
            "Archive: bad.zip\nA_lrwxrwxrwx  3.0 unx 7 tx stor 26-Dec-23 15:00 lnk\n",
            "lnk\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
}

#[cfg(unix)]
#[test]
fn unrar_cli_passes_no_comments_and_all_volumes_flags() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let args_log = dir.path().join("unrar_invocations.txt");
    let mock_unrar = dir.path().join("unrar");
    let script = format!(
        "#!/bin/sh\n\
         printf '%s\\n' \"$*\" >> '{}'\n\
         if [ \"$1\" = \"vt\" ]; then\n\
           echo 'Archive: test.part1.rar'\n\
           echo '        Name: ok.txt'\n\
           echo '        Type: File'\n\
           echo '        Size: 12'\n\
           echo '  Attributes: -rw-r--r--'\n\
         fi\n\
         exit 0\n",
        args_log.display()
    );
    fs::write(&mock_unrar, script).unwrap();
    fs::set_permissions(&mock_unrar, fs::Permissions::from_mode(0o755)).unwrap();

    let src = dir.path().join("test.part1.rar");
    fs::write(&src, b"dummy").unwrap();
    let dest = dir.path().join("out");
    fs::create_dir_all(&dest).unwrap();

    run_unrar_cli(&mock_unrar, &src, &dest, "", &None, test_budget()).unwrap();
    let logged = fs::read_to_string(&args_log).unwrap();
    let first_line = logged.lines().next().unwrap_or("");
    assert!(
        first_line.starts_with("vt "),
        "expected vt invocation, got: {first_line}"
    );
    assert!(
        first_line.contains(" -c- "),
        "unrar vt must pass -c-: {first_line}"
    );
    assert!(
        first_line.contains(" -v "),
        "unrar vt must pass -v: {first_line}"
    );
}

#[cfg(unix)]
#[test]
fn extractor_cli_drains_large_stderr_without_pipe_deadlock() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir().unwrap();
    let mock_bin = dir.path().join("chatty-ext");
    let script = "#!/bin/sh\n\
        awk 'BEGIN{for(i=0;i<3000;i++) printf \"WARN0123456789abcdef0123456789abcdef0123456789ab\\n\"}' >&2\n\
        exit 0\n";
    fs::write(&mock_bin, script).unwrap();
    fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();
    run_extractor_cli(&mock_bin, &[], "", &None).expect("must drain stderr without deadlock");
}

#[test]
fn listing_validators_fail_closed_and_block_embedded_newline_bypasses() {
    let dir = tempdir().unwrap();

    // 1. 7z -slt missing `----------` separator MUST fail closed (never Ok(()))
    assert!(matches!(
        validate_7z_slt_listing(
            "Listing archive: test.7z\nPath = ok.txt\nSize = 5\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_7z_slt_listing("", dir.path(), test_budget()),
        Err(ArchiveError::UnsafePath(_))
    ));

    // 2. 7z -slt unknown key embedded-newline bypass (`safe\nX = /../../escape`)
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nPath = safe\nX = /../../escape\nSize = 5\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    // Entry block not starting with Path
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nSize = 5\nPath = ok.txt\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));

    // 3. 7z -slt duplicate key / invalid numeric or boolean syntax (`Size = /../../escape`, duplicate `Size`)
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nPath = safe\nSize = /../../escape\nSize = 5\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nPath = safe\nSize = 10\nSize = 20\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nPath = safe\nFolder = ../../escape\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nPath = safe\nEncrypted = maybe\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nPath = safe\nLink = /etc/passwd\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));

    // 4. unrar vt blank-line state-reset bypass (`\nType: File\n\n../../escape`)
    assert!(matches!(
        validate_unrar_vt_listing(
            "        Name: safe\nType: File\n\n../../escape\n        Type: File\n        Size: 10\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    // Valid multi-volume transition between entries MUST still succeed!
    let valid_multivol = "\
Archive: bundle.part1.rar\n\
Details: RAR 5, volume\n\
\n\
    Name: dir/a.bin\n\
    Type: File\n\
    Size: 1024\n\
 Packed size: 512\n\
   Ratio: -->\n\
  Attributes: -rw-r--r--\n\
\n\
Archive: bundle.part2.rar\n\
Details: RAR 5, volume\n\
\n\
    Name: dir/b.bin\n\
    Type: File\n\
    Size: 64\n\
 Packed size: 64\n\
   Ratio: 100%\n\
  Attributes: ..A....\n";
    assert!(
        validate_unrar_vt_listing(valid_multivol, dir.path(), test_budget())
            .unwrap()
            .is_some()
    );

    // 5. unrar vt spoofed `Comment:` / `Size:` / `Packed size:` / `Ratio:` / `Attributes:` / duplicate fields
    // Spoofed Comment: before Type: (Type: MUST come immediately after Name:)
    assert!(matches!(
        validate_unrar_vt_listing(
            "        Name: safe\nComment: ../../escape\n        Type: File\n        Size: 10\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    // Spoofed Type: + Comment: followed by real Type: (duplicate Type:)
    assert!(matches!(
        validate_unrar_vt_listing(
            "        Name: safe\nType: File\nComment: ../../escape\n        Type: File\n        Size: 10\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    // Duplicate Comment:
    assert!(matches!(
        validate_unrar_vt_listing(
            "        Name: safe\n        Type: File\n     Comment: first\n     Comment: ../../escape\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    // Spoofed non-numeric Size: / Packed size: / malformed Ratio: / malformed Attributes:
    assert!(matches!(
        validate_unrar_vt_listing(
            "        Name: safe\n        Type: File\n        Size: ../../escape\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_unrar_vt_listing(
            "        Name: safe\n        Type: File\n Packed size: ../../escape\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_unrar_vt_listing(
            "        Name: safe\n        Type: File\n       Ratio: ../../escape\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        validate_unrar_vt_listing(
            "        Name: safe\n        Type: File\n  Attributes: ../../escape\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
}

#[test]
fn unzip_and_bsdtar_arg_builders_handle_empty_and_leading_dash_passwords() {
    let dest = Path::new("/tmp/extract_out");

    // Info-ZIP `unzip` MUST always receive `["-P", ""]` even when password is empty (no /dev/tty prompt!)
    let empty_unzip = build_unzip_extract_args("./a.zip", dest, "");
    let p_pos = empty_unzip
        .iter()
        .position(|a| a == "-P")
        .expect("unzip args must always include -P");
    assert_eq!(empty_unzip.get(p_pos + 1).map(String::as_str), Some(""));

    let pw_unzip = build_unzip_extract_args("./a.zip", dest, "-leading-dash");
    let p_pos2 = pw_unzip.iter().position(|a| a == "-P").unwrap();
    assert_eq!(
        pw_unzip.get(p_pos2 + 1).map(String::as_str),
        Some("-leading-dash")
    );

    // `bsdtar` MUST pass `--passphrase=<pw>` as a single argument (never separate `--passphrase` + `<pw>`)
    let bsdtar_args = build_bsdtar_extract_args("./a.zip", dest, "-leading-dash");
    assert!(
        bsdtar_args.contains(&"--passphrase=-leading-dash".to_string()),
        "expected single --passphrase=<pw> arg, got: {bsdtar_args:?}"
    );
    assert!(
        !bsdtar_args.contains(&"--passphrase".to_string()),
        "must not split --passphrase into two args: {bsdtar_args:?}"
    );
}

#[cfg(unix)]
#[test]
fn cli_extractors_pass_safe_flags_and_redact_passwords_from_errors() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let src = dir.path().join("sample.zip");
    fs::write(&src, b"dummy").unwrap();
    let dest = dir.path().join("out");
    fs::create_dir_all(&dest).unwrap();

    // 1. Mock `unzip`: verify empty password invokes `unzip` with `["-P", ""]`
    let unzip_log = dir.path().join("unzip_args.txt");
    let mock_unzip = dir.path().join("mock-unzip");
    let unzip_script = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"-Z\" ]; then\n\
           if [ \"$2\" = \"-1\" ]; then\n\
             echo 'ok.txt'\n\
           else\n\
             echo '-rw-r--r--  3.0 unx 4 tx stor 26-Dec-23 15:00 ok.txt'\n\
           fi\n\
           exit 0\n\
         fi\n\
         printf '<%s>\\n' \"$@\" > '{}'\n\
         exit 0\n",
        unzip_log.display()
    );
    fs::write(&mock_unzip, unzip_script).unwrap();
    fs::set_permissions(&mock_unzip, fs::Permissions::from_mode(0o755)).unwrap();
    run_unzip_cli(&mock_unzip, &src, &dest, "", &None, test_budget()).unwrap();
    let unzip_recorded: Vec<String> = fs::read_to_string(&unzip_log)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    let p_idx = unzip_recorded
        .iter()
        .position(|a| a == "<-P>")
        .expect("run_unzip_cli must pass -P even on empty password");
    assert_eq!(
        unzip_recorded.get(p_idx + 1).map(String::as_str),
        Some("<>"),
        "empty password must be passed right after -P: {unzip_recorded:?}"
    );

    // 2. Mock `bsdtar`: verify `--passphrase=-DashSecret!42` single arg AND password redaction on error!
    let secret_pw = "-DashSecret!42";
    let bsdtar_log = dir.path().join("bsdtar_args.txt");
    let mock_bsdtar = dir.path().join("mock-bsdtar");
    let bsdtar_script = format!(
        "#!/bin/sh\n\
         printf '<%s>\\n' \"$@\" >> '{}'\n\
         echo '---' >> '{}'\n\
         for a in \"$@\"; do\n\
           if [ \"$a\" = \"-tvf\" ]; then\n\
             echo '-rw-r--r--  0 user group 4 Dec 23 15:00 ok.txt'\n\
             exit 0\n\
           fi\n\
           if [ \"$a\" = \"-tf\" ]; then\n\
             echo 'ok.txt'\n\
             exit 0\n\
           fi\n\
         done\n\
         echo \"bsdtar: Incorrect passphrase for -DashSecret!42\" >&2\n\
         exit 1\n",
        bsdtar_log.display(),
        bsdtar_log.display()
    );
    fs::write(&mock_bsdtar, bsdtar_script).unwrap();
    fs::set_permissions(&mock_bsdtar, fs::Permissions::from_mode(0o755)).unwrap();

    let err_wp =
        run_bsdtar_cli(&mock_bsdtar, &src, &dest, secret_pw, &None, test_budget()).unwrap_err();
    assert!(
        matches!(err_wp, ArchiveError::WrongPassword(_)),
        "got: {err_wp:?}"
    );
    assert!(
        !err_wp.to_string().contains(secret_pw),
        "WrongPassword error leaked archive password: {err_wp}"
    );
    let bsdtar_recorded = fs::read_to_string(&bsdtar_log).unwrap();
    assert!(
        bsdtar_recorded.contains(&format!("<--passphrase={secret_pw}>")),
        "bsdtar must pass single --passphrase=<pw> arg: {bsdtar_recorded}"
    );
    assert!(
        !bsdtar_recorded.contains("<--passphrase>\n"),
        "bsdtar must never split --passphrase into two args: {bsdtar_recorded}"
    );

    // 3. Generic ArchiveError::Failed must also redact archive password (including leading-dash)!
    let mock_fail = dir.path().join("mock-fail-ext");
    fs::write(
        &mock_fail,
        "#!/bin/sh\necho \"fatal archive error with -DashSecret!42 in command\" >&2\nexit 2\n",
    )
    .unwrap();
    fs::set_permissions(&mock_fail, fs::Permissions::from_mode(0o755)).unwrap();
    let err_fail = run_extractor_cli(&mock_fail, &[], secret_pw, &None).unwrap_err();
    assert!(
        matches!(err_fail, ArchiveError::Failed(_)),
        "got: {err_fail:?}"
    );
    assert!(
        !err_fail.to_string().contains(secret_pw),
        "Failed error leaked archive password: {err_fail}"
    );
    assert!(
        err_fail.to_string().contains("***"),
        "expected redacted placeholder in error: {err_fail}"
    );
}

#[test]
fn pass4_7z_and_unrar_real_world_listings_and_embedded_newline_security_blocks() {
    let dir = tempdir().unwrap();

    // 1. Real-world unrar 7.x listing with Original OS, CRC32 MAC, Pack-CRC32, BLAKE2 MAC,
    //    Pack-BLAKE2, File version, Unix owner, Original name/time, and OS/2 Host OS MUST PASS.
    let unrar7_ok = "\
UNRAR 7.30 freeware      Copyright (c) 1993-2026 Alexander Roshal\n\
\n\
Archive: /tmp/release/pkg.part1.rar\n\
Details: RAR 5, solid, volume 1\n\
Original name: pkg_2026.rar\n\
Original time: 2026-12-23 18:52:26\n\
\n\
    Name: sub/payload.bin\n\
    Type: File\n\
    Size: 4096\n\
 Packed size: 2048\n\
   Ratio: 50%\n\
   mtime: 2026-12-23 18:52:26,123456789\n\
   ctime: 2026-12-23 18:50:00\n\
   atime: 2026-12-23 18:52:26\n\
  Attributes: -rw-r--r--\n\
   CRC32 MAC: 0D4A1185\n\
  Pack-CRC32: 1A2B3C4D\n\
 Original OS: Unix\n\
 Compression: RAR 5.0(v50) -m3 -md=32m\n\
   Flags: solid encrypted\n\
File version: 2\n\
  Unix owner: alice:users\n\
\n\
Archive: /tmp/release/pkg.part2.rar\n\
Details: RAR 5, solid, volume 2\n\
Original name: pkg_2026.part2.rar\n\
Original time: 2026-12-23 18:52:27\n\
\n\
    Name: os2/readme.txt\n\
    Type: File\n\
    Size: 12\n\
 Packed size: 12\n\
   Ratio: 100%\n\
  Attributes: ..A....\n\
  BLAKE2 MAC: 0123456789abcdef0123456789abcdef\n\
 Pack-BLAKE2: fedcba9876543210fedcba9876543210\n\
 Host OS: OS/2\n";
    assert!(
        validate_unrar_vt_listing(unrar7_ok, dir.path(), test_budget())
            .unwrap()
            .is_some()
    );

    // 2. Real-world 7z 26.06 RAR4/Unix/NTFS listing MUST PASS.
    let sevenz_ok = "\
7-Zip 26.06 (x64)\n\
----------\n\
Path = docs/manual.pdf\n\
Folder = -\n\
Size = 1024\n\
Packed Size = 512\n\
Modified = 2026-12-23 18:52:26.5591620\n\
Created = \n\
Accessed = \n\
Metadata Changed = 2026-12-23 18:52:26\n\
Attributes = A_-rw-r--r--\n\
Encrypted = -\n\
Commented = -\n\
Read-only = -\n\
Deleted = -\n\
IsHash = -\n\
Alternate Stream = -\n\
64-bit = +\n\
iNode = 12345\n\
User = alice\n\
Group = staff\n\
User ID = 1000\n\
Group ID = 100\n\
Host OS = Unix\n\
File System = NTFS\n\
Method = m3:20\n\
Dictionary Size = 32 MB\n\
CRC = 0D4A1185\n\
SHA-1 = a94a8fe5ccb19ba61c4c0873d391e987982fbbd3\n\
SHA-256 = 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n\
Checksum = 0D4A1185\n\
Position = 0\n\
Unpack Size = 1024\n\
Alternate Streams = 0\n\
Alternate Streams Size = 0\n\
Stream ID = 1\n\
Total Size = 1024\n\
Free Space = 0\n\
Symbolic Link = \n\
Hard Link = \n\
Copy Link = \n\
Device Major = \n\
Device Minor = \n\
Comment = Build 2026/12 (see https://example.com/docs)\n";
    assert!(validate_7z_slt_listing(sevenz_ok, dir.path(), test_budget()).is_ok());

    // 3. 7z security blocks: Copy Link, Device Major/Minor, Dev Major/Minor, Alternate Stream = +,
    //    invalid booleans, invalid timestamps/checksums/numerics, and embedded-newline traversal.
    for bad_7z in [
        "----------\nPath = link\nCopy Link = target\n",
        "----------\nPath = dev\nDevice Major = 1\n",
        "----------\nPath = dev\nDevice Minor = 3\n",
        "----------\nPath = dev\nDev Major = 1\n",
        "----------\nPath = dev\nDev Minor = 3\n",
        "----------\nPath = file.txt\nAlternate Stream = +\n",
        "----------\nPath = file.txt\nCommented = maybe\n",
        "----------\nPath = file.txt\nRead-only = yes\n",
        "----------\nPath = file.txt\nDeleted = yes\n",
        "----------\nPath = file.txt\nIsHash = 1\n",
        "----------\nPath = safe\nUser = /../../../escape.txt\n",
        "----------\nPath = safe\nComment = /../../../escape.txt\n\nPath = ok\n",
        "----------\nPath = safe\nShort Comment = ..\\escape.txt\n",
        "----------\nPath = safe\nHost OS = OS/2/../../escape\n",
        "----------\nPath = safe\nMethod = LZMA2/../../escape\n",
        "----------\nPath = safe\nGroup = foo\\bar\n",
        "----------\nPath = safe\nModified = /../../../escape.txt\n",
        "----------\nPath = safe\nMetadata Changed = not-a-timestamp\n",
        "----------\nPath = safe\nSHA-256 = ../../escape\n",
        "----------\nPath = safe\nUser ID = ../../escape\n",
        "----------\nPath = safe\nDictionary Size = ../escape\n",
    ] {
        assert!(
            matches!(
                validate_7z_slt_listing(bad_7z, dir.path(), test_budget()),
                Err(ArchiveError::UnsafePath(_))
            ),
            "7z listing MUST be rejected:\n{bad_7z}"
        );
    }

    // 4. unrar vt security blocks: Comment inside entry, Host OS/Original OS traversal,
    //    inter-entry and pre-entry header traversal, malformed timestamps/checksums/fields.
    for bad_unrar in [
        "        Name: safe\n        Type: File\n     Comment: hidden comment\n",
        "        Name: safe\n        Type: File\n     Host OS: /../../../escape.txt\n\n        Name: ok\n        Type: File\n",
        "        Name: safe\n        Type: File\n Original OS: Unix/escape\n",
        "        Name: safe\n        Type: File\n\nArchive: /../../../escape.txt\n        Name: ok\n        Type: File\n",
        "Archive: /../../../escape.txt\n        Name: ok\n        Type: File\n",
        "        Name: safe\n        Type: File\n\nOriginal name: /../../../escape.txt\n        Name: ok\n        Type: File\n",
        "        Name: safe\n        Type: File\n\nOriginal time: /../../../escape.txt\n        Name: ok\n        Type: File\n",
        "        Name: safe\n        Type: File\n\nDetails: /../../../escape.txt\n        Name: ok\n        Type: File\n",
        "        Name: safe\n        Type: File\n\nDetails: RAR 5 /../../escape\n        Name: ok\n        Type: File\n",
        "        Name: safe\n        Type: File\n\n----/../../../escape.txt\n        Name: ok\n        Type: File\n",
        "        Name: safe\n        Type: File\n\nVolume /../../../escape.txt\n        Name: ok\n        Type: File\n",
        "        Name: safe\n        Type: File\n       mtime: ../../escape\n",
        "        Name: safe\n        Type: File\n   CRC32 MAC: ../../escape\n",
        "        Name: safe\n        Type: File\n Compression: RAR 5 /../../escape\n",
        "        Name: safe\n        Type: File\n       Flags: solid/../../escape\n",
        "        Name: safe\n        Type: File\nFile version: ../1\n",
        "        Name: safe\n        Type: File\n  Unix owner: root/../../escape\n",
        "        Name: safe\n        Type: File\n     Service: ../CMT\n",
        "        Name: safe\n        Type: File\n NTFS stream: :Zone.Identifier\n",
    ] {
        assert!(
            matches!(
                validate_unrar_vt_listing(bad_unrar, dir.path(), test_budget()),
                Err(ArchiveError::UnsafePath(_))
            ),
            "unrar listing MUST be rejected:\n{bad_unrar}"
        );
    }
}

#[test]
fn real_7z_cli_slt_listing_validates_zip_7z_and_tar() {
    let Some(bin) = find_7z_bin() else {
        assert!(
            std::env::var_os("CI").is_none(),
            "7z CLI (`p7zip-full` / 7-Zip) is required in CI for real_7z_cli_slt_listing_validates_zip_7z_and_tar"
        );
        return;
    };
    let dir = tempdir().unwrap();
    let payload = dir.path().join("hello.txt");
    fs::write(&payload, b"real-7z-slt-check").unwrap();
    let dest = dir.path().join("dest");
    fs::create_dir_all(&dest).unwrap();

    for ext in ["zip", "7z", "tar"] {
        let arc = dir.path().join(format!("sample.{ext}"));
        let status = Command::new(&bin)
            .args(["a", "-y"])
            .arg(&arc)
            .arg(&payload)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn 7z a");
        assert!(status.success(), "7z a failed for {ext}");

        let listing = run_listing_cli(
            &bin,
            &[
                "l".into(),
                "-slt".into(),
                "-y".into(),
                "--".into(),
                safe_cli_archive_path(&arc).unwrap(),
            ],
            "",
            &None,
        )
        .expect("7z l -slt failed");
        validate_7z_slt_listing(&listing, &dest, test_budget()).unwrap_or_else(|e| {
            panic!("real 7z l -slt failed validation for {ext}: {e}\n{listing}")
        });
    }
}

#[test]
fn pass5_bsdtar_listing_blocks_ae_ifreg_hardlinks_and_desync_while_allowing_crlf_and_link_to_names()
{
    let dir = tempdir().unwrap();

    // 1. Legitimate Windows tar.exe CRLF output including a filename literally containing " link to "
    let ok_verbose_crlf = "\
drwxr-xr-x  0 user group 0 Dec 23 15:00 docs/\r\n\
-rw-r--r--  0 user group 12 Dec 23 15:00 docs/readme.txt\r\n\
-rw-r--r--  0 user group 42 Dec 23 15:00 docs/notes link to readme.txt\r\n";
    let ok_names_crlf = "\
docs/\r\n\
docs/readme.txt\r\n\
docs/notes link to readme.txt\r\n";
    assert!(
        validate_bsdtar_listing(ok_verbose_crlf, ok_names_crlf, dir.path(), test_budget()).is_ok()
    );

    // On non-Windows (where '>' is a legal filename char), filenames containing " -> " also pass.
    #[cfg(not(windows))]
    {
        assert!(
            validate_bsdtar_listing(
                "-rw-r--r--  0 user group 10 Dec 23 15:00 docs/a -> b.txt\n",
                "docs/a -> b.txt\n",
                dir.path(),
                test_budget()
            )
            .is_ok()
        );
    }

    // 2. AE_IFREG RAR5 hardlinks (`-rw-r--r--` mode + trailing ` link to <target>`) MUST be blocked
    for (verbose, names) in [
        (
            "-rw-r--r--  0 user group 0 Dec 23 15:00 evil_link link to ../../target\n",
            "evil_link\n",
        ),
        (
            "-rw-r--r--  0 user group 0 Dec 23 15:00 evil_link link to ../../target\r\n",
            "evil_link\r\n",
        ),
        (
            "-rw-r--r--  0 user group 0 Dec 23 15:00 evil_link link to evil_link\n",
            "evil_link\n",
        ),
        (
            "-rw-r--r--  0 user group 0 Dec 23 15:00 evil_link link to ../../dir evil_link\n",
            "evil_link\n",
        ),
        // Symlink suffix even with regular-file mode char
        (
            "-rw-r--r--  0 user group 0 Dec 23 15:00 evil_sym -> ../../target\n",
            "evil_sym\n",
        ),
        // Classic 'h' hardlink and 'l' symlink modes
        (
            "hrw-r--r--  0 user group 0 Dec 23 15:00 hard_entry link to target\n",
            "hard_entry\n",
        ),
        (
            "lrwxrwxrwx  0 user group 0 Dec 23 15:00 sym_entry -> target\n",
            "sym_entry\n",
        ),
        // Embedded-newline line-count desync
        (
            "-rw-r--r--  0 user group 4 Dec 23 15:00 safe.txt\n",
            "safe.txt\nextra.txt\n",
        ),
        (
            "-rw-r--r--  0 user group 4 Dec 23 15:00 safe.txt\n-rw-r--r--  0 user group 4 Dec 23 15:00 extra.txt\n",
            "safe.txt\n",
        ),
        // Same-count embedded-newline continuation lacking metadata prefix
        (
            "-rw-r--r--  0 user group 4 Dec 23 15:00 safe\ninnocent.txt\n",
            "safe\ninnocent.txt\n",
        ),
    ] {
        assert!(
            matches!(
                validate_bsdtar_listing(verbose, names, dir.path(), test_budget()),
                Err(ArchiveError::UnsafePath(_))
            ),
            "bsdtar listing MUST be rejected:\nverbose={verbose:?}\nnames={names:?}"
        );
    }
}

#[test]
fn pass5_unrar_vt_allows_unknown_question_mark_fields_and_rejects_malformed() {
    let dir = tempdir().unwrap();

    let unrar_unknown_fields = "\
UNRAR 7.30 freeware      Copyright (c) 1993-2026 Alexander Roshal\n\
\n\
Archive: /tmp/release/unknown_meta.rar\n\
Details: RAR 5\n\
Original time: ????-??-?? ??:??\n\
\n\
    Name: sub/unknown_meta.bin\n\
    Type: File\n\
    Size: 1024\n\
 Packed size: 512\n\
   mtime: ????-??-?? ??:??\n\
   ctime: ????-??-?? ??:??:??\n\
   atime: 2026-12-23 18:52:26\n\
  Attributes: ?\n";
    assert!(
        validate_unrar_vt_listing(unrar_unknown_fields, dir.path(), test_budget())
            .unwrap()
            .is_some()
    );

    // Strict rejections: Packed size / File version remain strictly numeric; malformed `?` rejected.
    for bad in [
        "        Name: ok.bin\n        Type: File\n Packed size: ?\n",
        "        Name: ok.bin\n        Type: File\nFile version: ?\n",
        "        Name: ok.bin\n        Type: File\n        Size: ??\n",
        "        Name: ok.bin\n        Type: File\n        Size: ? ../../escape\n",
        "        Name: ok.bin\n        Type: File\n  Attributes: ??\n",
        "        Name: ok.bin\n        Type: File\n  Attributes: ? ../../escape\n",
        "        Name: ok.bin\n        Type: File\n       mtime: ????-??-??\n",
        "        Name: ok.bin\n        Type: File\n       mtime: ????-??-?? ??:?? ../../escape\n",
        "Original time: ????-??-??\n        Name: ok.bin\n        Type: File\n",
    ] {
        assert!(
            matches!(
                validate_unrar_vt_listing(bad, dir.path(), test_budget()),
                Err(ArchiveError::UnsafePath(_))
            ),
            "malformed unrar '?' listing MUST be rejected:\n{bad}"
        );
    }
}

#[test]
fn pass5_path_traversal_dotdot_allows_ellipsis_and_dotdot_prefix_while_blocking_traversal() {
    let dir = tempdir().unwrap();

    for blocked in [
        "..",
        "../x",
        "..\\x",
        "/../../../escape.txt",
        "C:../evil",
        "C:..\\evil",
        "RAR 5 /../../escape",
        "foo .. bar",
        "/home/user/..",
        "C:\\Users\\..",
        "C:..",
    ] {
        assert!(
            has_path_traversal_dotdot(blocked),
            "must detect traversal in: {blocked:?}"
        );
    }

    for allowed in [
        "/home/user/Downloads/Album.../disc1.rar",
        "C:\\Users\\Alice\\Downloads\\..backup.rar",
        "https://example.com/.../docs",
        "/tmp/..hidden/file.rar",
        "/tmp/foo../bar.rar",
    ] {
        assert!(
            !has_path_traversal_dotdot(allowed),
            "must NOT false-positive on: {allowed:?}"
        );
    }

    // End-to-end unrar Archive: headers with legitimate `.../` and `\..backup.rar`
    let ok_unrar_paths = "\
Archive: /home/user/Downloads/Album.../disc1.rar\n\
Details: RAR 5\n\
\n\
    Name: track01.flac\n\
    Type: File\n\
    Size: 100\n\
\n\
Archive: C:\\Users\\Alice\\Downloads\\..backup.rar\n\
Details: RAR 5\n\
\n\
    Name: notes.txt\n\
    Type: File\n\
    Size: 10\n";
    assert!(
        validate_unrar_vt_listing(ok_unrar_paths, dir.path(), test_budget())
            .unwrap()
            .is_some()
    );

    // End-to-end unrar Archive: traversal (`C:../evil`) MUST still be blocked
    assert!(matches!(
        validate_unrar_vt_listing(
            "Archive: C:../evil\n        Name: ok.txt\n        Type: File\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));

    // End-to-end 7z Comment with `https://example.com/.../docs` passes; `C:../evil` blocked
    assert!(
        validate_7z_slt_listing(
            "----------\nPath = ok.txt\nSize = 5\nComment = https://example.com/.../docs\n",
            dir.path(),
            test_budget()
        )
        .is_ok()
    );
    assert!(matches!(
        validate_7z_slt_listing(
            "----------\nPath = ok.txt\nComment = C:../evil\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
}

#[test]
fn pass6_bsdtar_and_posix_acl_hardening_blocks_embedded_newline_hardlinks_and_unsafe_modes() {
    let dir = tempdir().unwrap();

    // 1. Valid 11-char ACL/xattr-suffixed regular files and directories MUST pass
    let ok_acl_verbose = "\
drwxr-xr-x@  0 user group 0 Dec 23 15:00 docs/\n\
-rw-r--r--+  0 user group 12 Dec 23 15:00 docs/readme.txt\n\
-rw-r--r--.  0 user group 12 Dec 23 15:00 docs/selinux.txt\n";
    let ok_acl_names = "docs/\ndocs/readme.txt\ndocs/selinux.txt\n";
    assert!(
        validate_bsdtar_listing(ok_acl_verbose, ok_acl_names, dir.path(), test_budget()).is_ok()
    );

    for ok_attr in [
        "-rw-r--r--+",
        "drwxr-xr-x@",
        "-rw-r--r--.",
        "A_-rw-r--r--+",
        "D_drwxr-xr-x@",
    ] {
        assert!(
            !is_unsafe_archive_attrs(ok_attr),
            "valid ACL regular/dir mode must not be flagged unsafe: {ok_attr}"
        );
        let bare = ok_attr.rsplit('_').next().unwrap_or(ok_attr);
        assert!(
            is_strict_posix_mode(bare),
            "valid ACL mode must be recognized by is_strict_posix_mode: {bare}"
        );
    }

    // 2. Embedded-newline AE_IFREG hardlinks (including forged mode-like continuation) MUST fail
    for (verbose, names) in [
        (
            "-rw-r--r--  0 user group 0 Dec 23 15:00 a\nb link to ../../target b\n",
            "a\nb\n",
        ),
        (
            "-rw-r--r--  0 user group 0 Dec 23 15:00 a\n-rw-r--r-- b link to ../../target -rw-r--r-- b\n",
            "a\n-rw-r--r-- b\n",
        ),
        // 11-char ACL unsafe modes
        (
            "crw-rw----+  0 root wheel 1, 3 Dec 23 15:00 null\n",
            "null\n",
        ),
        (
            "brw-rw----+  0 root wheel 1, 0 Dec 23 15:00 disk\n",
            "disk\n",
        ),
        ("prw-r--r--+  0 user group 0 Dec 23 15:00 pipe\n", "pipe\n"),
        (
            "lrwxrwxrwx+  0 user group 0 Dec 23 15:00 sym -> ../../target\n",
            "sym\n",
        ),
        (
            "hrw-r--r--+  0 user group 0 Dec 23 15:00 hard link to target\n",
            "hard\n",
        ),
        // Sockets and unknown mode type
        ("srwxr-xr-x   0 user group 0 Dec 23 15:00 sock\n", "sock\n"),
        (
            "srwxr-xr-x+  0 user group 0 Dec 23 15:00 sock_acl\n",
            "sock_acl\n",
        ),
        (
            "?---------   0 user group 0 Dec 23 15:00 unknown\n",
            "unknown\n",
        ),
    ] {
        assert!(
            matches!(
                validate_bsdtar_listing(verbose, names, dir.path(), test_budget()),
                Err(ArchiveError::UnsafePath(_))
            ),
            "bsdtar listing MUST be rejected:\nverbose={verbose:?}\nnames={names:?}"
        );
    }

    // 3. `is_unsafe_archive_attrs` / `is_unsafe_posix_mode` must reject ACL devices/symlinks, sockets, and `?`
    for bad_attr in [
        "crw-rw----+",
        "brw-rw----+",
        "prw-r--r--+",
        "lrwxrwxrwx+",
        "lrwxrwxrwx@",
        "srwxr-xr-x",
        "srwxr-xr-x+",
        "?---------",
        "?---------+",
        "A_crw-rw----+",
        "A_srwxr-xr-x",
        "A_?---------",
    ] {
        assert!(
            is_unsafe_archive_attrs(bad_attr),
            "must reject unsafe POSIX/ACL attr: {bad_attr}"
        );
    }
}

#[test]
fn pass6_parent_dir_or_dot_maps_empty_parent_to_current_dir() {
    assert_eq!(
        parent_dir_or_dot(Path::new("bundle.part1.rar")),
        Some(Path::new("."))
    );
    assert_eq!(
        parent_dir_or_dot(Path::new("/a/b.rar")),
        Some(Path::new("/a"))
    );
    assert_eq!(
        parent_dir_or_dot(Path::new("sub/b.rar")),
        Some(Path::new("sub"))
    );
    assert_eq!(parent_dir_or_dot(Path::new("")), None);
}

#[test]
fn pass7_bsdtar_hardlink_to_prefix_and_zipinfo_unknown_dos_mode_hardening() {
    let dir = tempdir().unwrap();

    // 1. AE_IFREG hardlinks named "to <target>" (whose stripped prefix ends with " link "
    //    and extra entry text) MUST be rejected as UnsafePath.
    for (verbose, names) in [
        (
            "-rw-r--r--  0 user group 0 Dec 23 15:00 to /etc/passwd link to /etc/passwd\n",
            "to /etc/passwd\n",
        ),
        (
            "-rw-r--r--  0 user group 0 Dec 23 15:00 to target.txt link to target.txt\n",
            "to target.txt\n",
        ),
        (
            "-rw-r--r--  0 user group 0 Dec 23  2024 to target.txt link to target.txt\r\n",
            "to target.txt\r\n",
        ),
        // Malformed metadata prefixes (too few tokens, non-numeric nlink/size, bad time/year)
        ("-rw-r--r--  0 12 Dec 15:00 short.txt\n", "short.txt\n"),
        (
            "-rw-r--r--  x user group 12 Dec 23 15:00 bad_nlink.txt\n",
            "bad_nlink.txt\n",
        ),
        (
            "-rw-r--r--  0 user group twelve Dec 23 15:00 bad_size.txt\n",
            "bad_size.txt\n",
        ),
        (
            "-rw-r--r--  0 user group 12 Dec 23 15:00 extra_tok bad_time.txt\n",
            "bad_time.txt\n",
        ),
        (
            "-rw-r--r--  0 user group 12 Dec 23 202 bad_year.txt\n",
            "bad_year.txt\n",
        ),
    ] {
        assert!(
            matches!(
                validate_bsdtar_listing(verbose, names, dir.path(), test_budget()),
                Err(ArchiveError::UnsafePath(_))
            ),
            "bsdtar listing MUST be rejected:\nverbose={verbose:?}\nnames={names:?}"
        );
    }

    // 2. Legitimate regular files (including "to /etc/passwd", "docs/notes link to readme.txt",
    //    YYYY timestamps, 1-digit hour, day-first locales, 6-token listings, multi-word owners) pass.
    for (verbose, names) in [
        (
            "-rw-r--r--  0 user group 12 Dec 23 15:00 to /etc/passwd\n",
            "to /etc/passwd\n",
        ),
        (
            "-rw-r--r--  0 user group 12 Dec 23 15:00 to target.txt\n",
            "to target.txt\n",
        ),
        (
            "-rw-r--r--  0 user group 42 Dec 23 15:00 docs/notes link to readme.txt\n",
            "docs/notes link to readme.txt\n",
        ),
        (
            "-rw-r--r--  1 1000 1000 1024 Dec 23  2024 archive.bin\n",
            "archive.bin\n",
        ),
        (
            "-rw-r--r--  0 user group 12 23 Dec  9:05 day_first.txt\n",
            "day_first.txt\n",
        ),
        (
            "-rw-r--r--  1 12 Dec 23 15:00 minimal_6tok.txt\n",
            "minimal_6tok.txt\n",
        ),
        (
            "-rw-r--r--  0 NT AUTHORITY\\SYSTEM Users 12 Dec 23 15:00 win_owner.txt\n",
            "win_owner.txt\n",
        ),
    ] {
        assert!(
            validate_bsdtar_listing(verbose, names, dir.path(), test_budget()).is_ok(),
            "valid bsdtar listing MUST pass:\nverbose={verbose:?}\nnames={names:?}"
        );
    }

    // 3. zipinfo DOS unknown type `?rw-a--` MUST fail closed as UnsafePath, while `-` and `d` pass.
    assert!(matches!(
        validate_unzip_zipinfo_listing(
            "?rw-a--     2.0 fat       20 t- defN 26-Dec-23 15:00 weird.bin\n",
            "weird.bin\n",
            dir.path(),
            test_budget()
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(
        validate_unzip_zipinfo_listing(
            "drw-a--     2.0 fat        0 bx stor 26-Dec-23 15:00 sub/\n\
         -rw-a--     2.0 fat       20 t- defN 26-Dec-23 15:00 sub/ok.txt\n",
            "sub/\nsub/ok.txt\n",
            dir.path(),
            test_budget()
        )
        .is_ok()
    );
}

#[test]
fn pass9_detect_archive_encryption_overflow_and_truncation_safety() {
    const VINT_U64_MAX: [u8; 10] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];

    // 0. read_rar5_vint near usize::MAX must never panic on offset + 10
    assert_eq!(read_rar5_vint(&VINT_U64_MAX, usize::MAX - 2), None);
    assert_eq!(read_rar5_vint(&VINT_U64_MAX, 0), Some((u64::MAX, 10)));

    // 1. Crafted RAR5 with head_size = u64::MAX (head_type = 1, 2, 4)
    let mut rar5_max_head_mhd = b"Rar!\x1a\x07\x01\x00".to_vec();
    rar5_max_head_mhd.extend_from_slice(&[0u8; 4]); // CRC
    rar5_max_head_mhd.extend_from_slice(&VINT_U64_MAX); // head_size = u64::MAX
    rar5_max_head_mhd.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]); // type=1, flags=0
    assert_eq!(
        detect_archive_encryption(&rar5_max_head_mhd, &[], rar5_max_head_mhd.len() as u64),
        None
    );

    let mut rar5_max_head_file = b"Rar!\x1a\x07\x01\x00".to_vec();
    rar5_max_head_file.extend_from_slice(&[0u8; 4]);
    rar5_max_head_file.extend_from_slice(&VINT_U64_MAX); // head_size = u64::MAX
    rar5_max_head_file.extend_from_slice(&[0x02, 0x00, 0x00, 0x00]); // type=2, flags=0
    assert_eq!(
        detect_archive_encryption(&rar5_max_head_file, &[], rar5_max_head_file.len() as u64),
        None
    );

    let mut rar5_max_head_enc = b"Rar!\x1a\x07\x01\x00".to_vec();
    rar5_max_head_enc.extend_from_slice(&[0u8; 4]);
    rar5_max_head_enc.extend_from_slice(&VINT_U64_MAX); // head_size = u64::MAX
    rar5_max_head_enc.extend_from_slice(&[0x04, 0x00, 0x00, 0x00]); // type=4 (encrypted)
    assert_eq!(
        detect_archive_encryption(&rar5_max_head_enc, &[], rar5_max_head_enc.len() as u64),
        Some(true)
    );

    // 2. Crafted RAR5 file block with data_size = u64::MAX -> bounded termination, unencrypted
    let mut rar5_max_data = b"Rar!\x1a\x07\x01\x00".to_vec();
    rar5_max_data.extend_from_slice(&[0u8; 4]); // CRC
    rar5_max_data.push(13); // head_size = 13 (covers type + flags + 10-byte data_size + file_flags)
    rar5_max_data.push(0x02); // head_type = 2 (file)
    rar5_max_data.push(0x02); // head_flags = DATA_SIZE present
    rar5_max_data.extend_from_slice(&VINT_U64_MAX); // data_size = u64::MAX
    rar5_max_data.push(0x00); // file_flags = 0 (non-dir)
    assert_eq!(
        detect_archive_encryption(&rar5_max_data, &[], u64::MAX),
        Some(false)
    );

    // 3. Crafted RAR5 file block with extra area rec_size = u64::MAX (non-enc & enc rec_type)
    let mut rar5_max_rec_plain = b"Rar!\x1a\x07\x01\x00".to_vec();
    rar5_max_rec_plain.extend_from_slice(&[0u8; 4]); // CRC
    rar5_max_rec_plain.push(15); // head_size = 15 (type + flags + extra_size + file_flags + 11-byte extra)
    rar5_max_rec_plain.push(0x02); // head_type = 2 (file)
    rar5_max_rec_plain.push(0x01); // head_flags = EXTRA_SIZE present
    rar5_max_rec_plain.push(11); // extra_size = 11
    rar5_max_rec_plain.push(0x00); // file_flags = 0 (non-dir)
    rar5_max_rec_plain.extend_from_slice(&VINT_U64_MAX); // rec_size = u64::MAX
    rar5_max_rec_plain.push(0x02); // rec_type = 0x02 (not encryption)
    assert_eq!(
        detect_archive_encryption(&rar5_max_rec_plain, &[], rar5_max_rec_plain.len() as u64),
        Some(false)
    );

    let mut rar5_max_rec_enc = rar5_max_rec_plain.clone();
    *rar5_max_rec_enc.last_mut().unwrap() = 0x01; // rec_type = 0x01 (encryption)
    assert_eq!(
        detect_archive_encryption(&rar5_max_rec_enc, &[], rar5_max_rec_enc.len() as u64),
        Some(true)
    );

    // 4. Crafted ZIP64 LFH with comp_sz = u32::MAX (0xFFFF_FFFF) and max fn_len/ex_len
    let mut zip64_max = vec![0u8; 64];
    zip64_max[0..4].copy_from_slice(b"PK\x03\x04");
    zip64_max[18..22].copy_from_slice(&u32::MAX.to_le_bytes()); // comp_sz = u32::MAX
    zip64_max[26..28].copy_from_slice(&5u16.to_le_bytes());
    zip64_max[28..30].copy_from_slice(&u16::MAX.to_le_bytes()); // ex_len = u16::MAX
    zip64_max[30..35].copy_from_slice(b"a.bin");
    assert_eq!(
        detect_archive_encryption(&zip64_max, &[], 5 * 1024 * 1024 * 1024),
        Some(false)
    );

    let mut zip64_max_fn = vec![0u8; 64];
    zip64_max_fn[0..4].copy_from_slice(b"PK\x03\x04");
    zip64_max_fn[18..22].copy_from_slice(&u32::MAX.to_le_bytes());
    zip64_max_fn[26..28].copy_from_slice(&u16::MAX.to_le_bytes());
    zip64_max_fn[28..30].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(
        detect_archive_encryption(&zip64_max_fn, &[], 64),
        Some(false)
    );

    // 5. Crafted RAR4 with pack_size = u32::MAX and service header add_size = u32::MAX
    let mut rar4_max_pack = b"Rar!\x1a\x07\x00".to_vec();
    rar4_max_pack.extend_from_slice(&[0x00, 0x00, 0x74, 0x00, 0x00, 0x20, 0x00]); // file hdr, size=32
    rar4_max_pack.extend_from_slice(&u32::MAX.to_le_bytes()); // pack_size = u32::MAX
    rar4_max_pack.resize(64, 0);
    assert_eq!(
        detect_archive_encryption(&rar4_max_pack, &[], u64::MAX),
        Some(false)
    );

    let mut rar4_max_add = b"Rar!\x1a\x07\x00".to_vec();
    rar4_max_add.extend_from_slice(&[0x00, 0x00, 0x7A, 0x00, 0x80, 0x10, 0x00]); // ADD_SIZE flag 0x8000
    rar4_max_add.extend_from_slice(&u32::MAX.to_le_bytes()); // add_size = u32::MAX
    rar4_max_add.resize(64, 0);
    assert_eq!(
        detect_archive_encryption(&rar4_max_add, &[], u64::MAX),
        None
    );

    // Truncated 7-byte RAR4 0x74 header (no pack_size bytes remaining)
    let mut rar4_short = b"Rar!\x1a\x07\x00".to_vec();
    rar4_short.extend_from_slice(&[0x00, 0x00, 0x74, 0x00, 0x00, 0x07, 0x00]);
    assert_eq!(detect_archive_encryption(&rar4_short, &[], 14), Some(false));
}

#[cfg(unix)]
#[test]
fn pass9_strip_symlinks_in_tree_removes_directory_symlinks_without_touching_target() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let outside = dir.path().join("outside_dir");
    fs::create_dir_all(&outside).unwrap();
    let secret = outside.join("keep.txt");
    fs::write(&secret, b"safe").unwrap();

    let stage = dir.path().join("stage");
    fs::create_dir_all(stage.join("sub")).unwrap();
    fs::write(stage.join("sub/normal.txt"), b"ok").unwrap();
    let dir_link = stage.join("sub/escape_dir");
    symlink(&outside, &dir_link).unwrap();

    strip_symlinks_in_tree(&stage);

    assert!(
        fs::symlink_metadata(&dir_link).is_err(),
        "directory symlink must be removed"
    );
    assert!(stage.join("sub/normal.txt").is_file());
    assert!(
        secret.is_file(),
        "outside target contents must remain untouched"
    );
}

#[cfg(unix)]
#[test]
fn pass10_merge_staged_tree_propagates_destination_symlink_unlink_failure() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempdir().unwrap();
    let outside = dir.path().join("outside_secret.txt");
    fs::write(&outside, b"do-not-overwrite").unwrap();

    let stage = dir.path().join("stage");
    fs::create_dir_all(&stage).unwrap();
    fs::write(stage.join("victim.txt"), b"attacker-payload").unwrap();

    let dest = dir.path().join("dest");
    fs::create_dir_all(&dest).unwrap();
    let dest_link = dest.join("victim.txt");
    symlink(&outside, &dest_link).unwrap();

    // Make destination read-only so unlinking the pre-existing symlink fails (non-root)
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o555)).unwrap();
    let ro_enforced = fs::File::create(dest.join(".__ro_probe")).is_err();
    if ro_enforced {
        let err = merge_staged_tree(&stage, &dest, &dest).unwrap_err();
        assert!(
            matches!(err, ArchiveError::UnsafePath(ref msg) if msg.contains("Failed to remove existing symlink at destination")),
            "expected UnsafePath propagating destination symlink unlink failure, got: {err:?}"
        );
        assert_eq!(
            fs::read(&outside).unwrap(),
            b"do-not-overwrite",
            "outside symlink target must not be overwritten"
        );
    }
    // Restore write permissions so tempdir drops cleanly
    let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o755));
}

#[test]
fn find_multipart_group_separates_split_archive_kinds_and_rejects_symlinks() {
    let dir = tempdir().unwrap();

    // 1. Bare `.zip` must never mix with `.partN.rar` sharing the same base stem
    let release_zip = dir.path().join("release.zip");
    let release_p1 = dir.path().join("release.part1.rar");
    let release_p2 = dir.path().join("release.part2.rar");
    fs::write(&release_zip, b"zip").unwrap();
    fs::write(&release_p1, b"rar1").unwrap();
    fs::write(&release_p2, b"rar2").unwrap();

    assert_eq!(
        find_multipart_group(&release_zip),
        vec![release_zip.clone()]
    );
    assert_eq!(
        find_multipart_group(&release_p1),
        vec![release_p1.clone(), release_p2.clone()]
    );
    assert_eq!(
        find_multipart_group(&release_p2),
        vec![release_p1.clone(), release_p2.clone()]
    );

    // 2. Bare `.rar` (OldRar) must never mix with `.zip` + `.z01` (WinZip)
    let backup_rar = dir.path().join("backup.rar");
    let backup_zip = dir.path().join("backup.zip");
    let backup_z01 = dir.path().join("backup.z01");
    fs::write(&backup_rar, b"rar").unwrap();
    fs::write(&backup_zip, b"zip").unwrap();
    fs::write(&backup_z01, b"z01").unwrap();

    assert_eq!(find_multipart_group(&backup_rar), vec![backup_rar.clone()]);
    assert_eq!(
        find_multipart_group(&backup_zip),
        vec![backup_zip.clone(), backup_z01.clone()]
    );
    assert_eq!(
        find_multipart_group(&backup_z01),
        vec![backup_zip.clone(), backup_z01.clone()]
    );

    // Adding OldRar `.r00` joins ONLY `backup.rar`, never `backup.zip` / `backup.z01`
    let backup_r00 = dir.path().join("backup.r00");
    fs::write(&backup_r00, b"r00").unwrap();
    assert_eq!(
        find_multipart_group(&backup_rar),
        vec![backup_rar.clone(), backup_r00.clone()]
    );
    assert_eq!(
        find_multipart_group(&backup_zip),
        vec![backup_zip.clone(), backup_z01.clone()]
    );

    // 3. Numeric split `foo.zip.001` must never mix with bare WinZip `foo.zip.zip`
    let foo_001 = dir.path().join("foo.zip.001");
    let foo_002 = dir.path().join("foo.zip.002");
    let foo_zip_zip = dir.path().join("foo.zip.zip");
    fs::write(&foo_001, b"001").unwrap();
    fs::write(&foo_002, b"002").unwrap();
    fs::write(&foo_zip_zip, b"zz").unwrap();

    assert_eq!(
        find_multipart_group(&foo_001),
        vec![foo_001.clone(), foo_002.clone()]
    );
    assert_eq!(
        find_multipart_group(&foo_zip_zip),
        vec![foo_zip_zip.clone()]
    );

    // 4. Symlinked sibling volumes MUST be ignored (never followed into group)
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = dir.path().join("outside_secret.bin");
        fs::write(&outside, b"secret").unwrap();

        let sym_p3 = dir.path().join("release.part3.rar");
        let sym_z02 = dir.path().join("backup.z02");
        let sym_003 = dir.path().join("foo.zip.003");
        symlink(&outside, &sym_p3).unwrap();
        symlink(&outside, &sym_z02).unwrap();
        symlink(&outside, &sym_003).unwrap();

        assert_eq!(
            find_multipart_group(&release_p1),
            vec![release_p1.clone(), release_p2.clone()],
            "symlinked .part3.rar volume must be excluded"
        );
        assert_eq!(
            find_multipart_group(&backup_zip),
            vec![backup_zip.clone(), backup_z01.clone()],
            "symlinked .z02 volume must be excluded"
        );
        assert_eq!(
            find_multipart_group(&foo_001),
            vec![foo_001.clone(), foo_002.clone()],
            "symlinked .003 volume must be excluded"
        );
    }
}

#[test]
fn multi_stream_tar_gz_and_tar_bz2_extract_all_members_without_truncation() {
    use bzip2::write::BzEncoder;
    use flate2::write::GzEncoder;

    // Build a raw TAR with two files spanning > 2 blocks, then compress into TWO concatenated
    // gzip members (like `pigz`) and TWO concatenated bzip2 members (like `pbzip2`)!
    let tar_bytes = {
        let mut tb = tar::Builder::new(Vec::new());
        let body1 = b"first-member-payload-0123456789".repeat(200);
        let mut h1 = tar::Header::new_gnu();
        h1.set_size(body1.len() as u64);
        h1.set_mode(0o644);
        h1.set_cksum();
        tb.append_data(&mut h1, "part1/alpha.txt", &body1[..])
            .unwrap();

        let body2 = b"second-member-payload-abcdefghij".repeat(200);
        let mut h2 = tar::Header::new_gnu();
        h2.set_size(body2.len() as u64);
        h2.set_mode(0o644);
        h2.set_cksum();
        tb.append_data(&mut h2, "part2/beta.txt", &body2[..])
            .unwrap();
        tb.into_inner().unwrap()
    };
    let split_at = tar_bytes.len() / 2;

    // Multi-stream .tar.gz (pigz-style)
    let dir = tempdir().unwrap();
    let mut gz_concat = Vec::new();
    for slice in [&tar_bytes[..split_at], &tar_bytes[split_at..]] {
        let mut enc = GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(slice).unwrap();
        gz_concat.extend_from_slice(&enc.finish().unwrap());
    }
    let tgz_path = dir.path().join("pigz_multi.tar.gz");
    fs::write(&tgz_path, &gz_concat).unwrap();
    let out_gz = extract_archive(
        &tgz_path,
        &ExtractOptions {
            disable_external_tools: true,
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        fs::read(out_gz.join("part1/alpha.txt")).unwrap(),
        b"first-member-payload-0123456789".repeat(200)
    );
    assert_eq!(
        fs::read(out_gz.join("part2/beta.txt")).unwrap(),
        b"second-member-payload-abcdefghij".repeat(200)
    );

    // Multi-stream .tar.bz2 (pbzip2-style)
    let mut bz_concat = Vec::new();
    for slice in [&tar_bytes[..split_at], &tar_bytes[split_at..]] {
        let mut enc = BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        enc.write_all(slice).unwrap();
        bz_concat.extend_from_slice(&enc.finish().unwrap());
    }
    let tbz_path = dir.path().join("pbzip2_multi.tar.bz2");
    fs::write(&tbz_path, &bz_concat).unwrap();
    let out_bz = extract_archive(
        &tbz_path,
        &ExtractOptions {
            disable_external_tools: true,
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        fs::read(out_bz.join("part1/alpha.txt")).unwrap(),
        b"first-member-payload-0123456789".repeat(200)
    );
    assert_eq!(
        fs::read(out_bz.join("part2/beta.txt")).unwrap(),
        b"second-member-payload-abcdefghij".repeat(200)
    );
}

#[test]
fn zero_copy_multivolume_reader_and_split_zip_7z_tar_extraction_create_no_joined_copy() {
    let dir = tempdir().unwrap();

    // 1. Direct Read + Seek tests across 3 unevenly sized volumes
    let v1 = dir.path().join("raw.bin.001");
    let v2 = dir.path().join("raw.bin.002");
    let v3 = dir.path().join("raw.bin.003");
    fs::write(&v1, b"AAAAABBBBB").unwrap();
    fs::write(&v2, b"CCCCC").unwrap();
    fs::write(&v3, b"DDDDDEEEEEFFFFF").unwrap();

    let mut mv = MultiVolumeReader::open(vec![v1, v2, v3]).unwrap();
    assert_eq!(mv.total_len(), 30);
    let mut all = Vec::new();
    mv.read_to_end(&mut all).unwrap();
    assert_eq!(all, b"AAAAABBBBBCCCCCDDDDDEEEEEFFFFF");
    mv.seek(SeekFrom::Start(8)).unwrap();
    let mut mid = [0u8; 9];
    mv.read_exact(&mut mid).unwrap();
    assert_eq!(&mid, b"BBCCCCCDD");
    mv.seek(SeekFrom::End(-5)).unwrap();
    let mut tail = [0u8; 5];
    mv.read_exact(&mut tail).unwrap();
    assert_eq!(&tail, b"FFFFF");
    assert!(mv.seek(SeekFrom::Start(0)).is_ok());
    assert!(mv.seek(SeekFrom::Current(-1)).is_err());

    // 2. Zero-copy `.zip.001` + `.zip.002` + `.zip.003` extraction!
    let zip_bytes = {
        let mut cur = io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur);
            zw.start_file("sub/hello.txt", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(&b"zero-copy-zip-volume-data!".repeat(100))
                .unwrap();
            zw.finish().unwrap();
        }
        cur.into_inner()
    };
    let chunk_sz = (zip_bytes.len() / 3).max(1);
    for (idx, chunk) in zip_bytes.chunks(chunk_sz).enumerate() {
        fs::write(
            dir.path().join(format!("splitzip.zip.{:03}", idx + 1)),
            chunk,
        )
        .unwrap();
    }
    let zip001 = dir.path().join("splitzip.zip.001");
    let out_zip = extract_archive(
        &zip001,
        &ExtractOptions {
            disable_external_tools: true,
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        fs::read(out_zip.join("sub/hello.txt")).unwrap(),
        b"zero-copy-zip-volume-data!".repeat(100)
    );
    // Ensure zero `.__aether_joined_*` files remain or were needed
    assert!(!fs::read_dir(dir.path()).unwrap().flatten().any(|e| {
        e.file_name()
            .to_string_lossy()
            .starts_with(".__aether_joined_")
    }));

    // 3. Zero-copy `.7z.001` + `.7z.002` extraction!
    let sz_bytes = {
        let mut cur = io::Cursor::new(Vec::new());
        {
            let mut sw = sevenz_rust2::ArchiveWriter::new(&mut cur).unwrap();
            let data = b"zero-copy-7z-volume-payload!".repeat(80);
            sw.push_archive_entry(
                ArchiveEntry::new_file("dir/item.txt"),
                Some(io::Cursor::new(data)),
            )
            .unwrap();
            sw.finish().unwrap();
        }
        cur.into_inner()
    };
    let half = (sz_bytes.len() / 2).max(1);
    fs::write(dir.path().join("split7z.7z.001"), &sz_bytes[..half]).unwrap();
    fs::write(dir.path().join("split7z.7z.002"), &sz_bytes[half..]).unwrap();
    let out_7z = extract_archive(
        &dir.path().join("split7z.7z.001"),
        &ExtractOptions {
            disable_external_tools: true,
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        fs::read(out_7z.join("dir/item.txt")).unwrap(),
        b"zero-copy-7z-volume-payload!".repeat(80)
    );
}

#[test]
fn sevenz_symlink_and_reparse_point_entries_are_rejected() {
    let mut regular = ArchiveEntry::new_file("ok.txt");
    regular.has_windows_attributes = true;
    regular.windows_attributes = (0o100644u32 << 16) | 0x20;
    assert!(!is_7z_entry_unsafe_link_or_special(&regular));

    let mut unix_symlink = ArchiveEntry::new_file("evil_link");
    unix_symlink.has_windows_attributes = true;
    unix_symlink.windows_attributes = (0o120777u32 << 16) | 0x20;
    assert!(is_7z_entry_unsafe_link_or_special(&unix_symlink));

    let mut win_reparse = ArchiveEntry::new_file("evil_junction");
    win_reparse.has_windows_attributes = true;
    win_reparse.windows_attributes = 0x0400; // FILE_ATTRIBUTE_REPARSE_POINT
    assert!(is_7z_entry_unsafe_link_or_special(&win_reparse));

    // End-to-end: build a real 7z archive carrying a Unix S_IFLNK attribute and assert safe_extract_7z rejects it!
    let dir = tempdir().unwrap();
    let sz_path = dir.path().join("symlink_attack.7z");
    {
        let mut sw = sevenz_rust2::ArchiveWriter::create(&sz_path).unwrap();
        let mut entry = ArchiveEntry::new_file("escape_link");
        entry.has_windows_attributes = true;
        entry.windows_attributes = 0o120777u32 << 16;
        sw.push_archive_entry(entry, Some(io::Cursor::new(b"/etc/passwd".to_vec())))
            .unwrap();
        sw.finish().unwrap();
    }
    let err = extract_archive(
        &sz_path,
        &ExtractOptions {
            disable_external_tools: true,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, ArchiveError::UnsafePath(_)),
        "7z archive with Unix S_IFLNK attribute must be rejected with UnsafePath, got: {err:?}"
    );
}

#[test]
fn wrong_password_short_circuits_directly_to_next_password_without_extractor_storm() {
    let dir = tempdir().unwrap();
    let zp = dir.path().join("aes_pw_loop.zip");
    {
        let f = File::create(&zp).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .with_aes_encryption(zip::AesMode::Aes256, "correct-horse-battery");
        zw.start_file("secret.txt", opts).unwrap();
        zw.write_all(b"top secret payload").unwrap();
        zw.finish().unwrap();
    }

    // Many wrong passwords before the valid one: native WrongPassword MUST short-circuit
    // straight to the next password without spawning external CLIs on every wrong guess.
    let mut pw_list: Vec<String> = (0..16).map(|i| format!("wrong-guess-{i}")).collect();
    pw_list.push("correct-horse-battery".into());
    let started = Instant::now();
    let out = extract_archive(
        &zp,
        &ExtractOptions {
            passwords: pw_list,
            disable_external_tools: false,
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        fs::read(out.join("secret.txt")).unwrap(),
        b"top secret payload"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "password loop took too long ({:?}), suggesting Cartesian extractor storm",
        started.elapsed()
    );

    // When all passwords are wrong, return WrongPassword cleanly
    let err = extract_archive(
        &zp,
        &ExtractOptions {
            passwords: vec!["nope1".into(), "nope2".into()],
            disable_external_tools: false,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, ArchiveError::WrongPassword(_)),
        "got: {err:?}"
    );
}

#[test]
fn wrong_password_mapping_gates_on_encryption_and_preserves_enospc() {
    // 1. 7z ENOSPC wrapped in MaybeBadPassword MUST return InsufficientDiskSpace even if encrypted
    #[cfg(unix)]
    let enospc_err = io::Error::from_raw_os_error(28);
    #[cfg(windows)]
    let enospc_err = io::Error::from_raw_os_error(112);
    assert!(matches!(
        map_7z_extract_error(SevenZError::MaybeBadPassword(enospc_err), true),
        ArchiveError::InsufficientDiskSpace(_)
    ));

    // 2. Unencrypted 7z ChecksumVerificationFailed / MaybeBadPassword must NOT map to WrongPassword
    assert!(matches!(
        map_7z_extract_error(SevenZError::ChecksumVerificationFailed, false),
        ArchiveError::Failed(_)
    ));
    assert!(matches!(
        map_7z_extract_error(
            SevenZError::MaybeBadPassword(io::Error::other("corrupt stream")),
            false
        ),
        ArchiveError::Failed(_)
    ));
    // Encrypted 7z checksum / bad-password errors DO map to WrongPassword
    assert!(matches!(
        map_7z_extract_error(SevenZError::ChecksumVerificationFailed, true),
        ArchiveError::WrongPassword(_)
    ));
    assert!(matches!(
        map_7z_extract_error(
            SevenZError::MaybeBadPassword(io::Error::other("bad key")),
            true
        ),
        ArchiveError::WrongPassword(_)
    ));

    // 3. Corrupt unencrypted ZIP entry returns Failed, NEVER WrongPassword
    let mut zip_bytes = {
        let mut cur = io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("corrupt.bin", opts).unwrap();
            zw.write_all(&b"hello corrupt zip payload ".repeat(64))
                .unwrap();
            zw.finish().unwrap();
        }
        cur.into_inner()
    };
    // Flip a byte inside the compressed deflate payload (well past the 30+11 local header)
    let flip_idx = 50.min(zip_bytes.len() - 1);
    zip_bytes[flip_idx] ^= 0xFF;
    let out_dir = tempdir().unwrap();
    let zip_err =
        safe_extract_zip_reader(io::Cursor::new(zip_bytes), out_dir.path(), "", &None, None)
            .unwrap_err();
    assert!(
        matches!(zip_err, ArchiveError::Failed(_)),
        "corrupt unencrypted ZIP must return Failed (not WrongPassword), got: {zip_err:?}"
    );

    // 4. is_password_error_text rejects unsupported/unknown method and bare 'encrypted'
    assert!(!is_password_error_text(
        "Unsupported Method for encrypted archive"
    ));
    assert!(!is_password_error_text("unknown method: zstd"));
    assert!(!is_password_error_text("encrypted header metadata info"));
    assert!(is_password_error_text(
        "Can not open encrypted archive. Wrong password?"
    ));
    assert!(is_password_error_text(
        "CRC failed in encrypted file. Incorrect password"
    ));
    assert!(is_password_error_text(
        "Enter password (will not be echoed):"
    ));
}

#[test]
fn maybe_unpack_7z_staged_tar_unpacks_single_inner_tar_file() {
    let dir = tempdir().unwrap();
    let stage_dir = dir.path().join("stage");
    fs::create_dir_all(&stage_dir).unwrap();

    // Simulate 7z stage-1 output for `release.tar.gz`: a single `release.tar` file in stage_dir
    let inner_tar = stage_dir.join("release.tar");
    {
        let f = File::create(&inner_tar).unwrap();
        let mut tb = tar::Builder::new(f);
        let data = b"two-stage-compressed-tar-contents!";
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(data.len() as u64);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tb.append_data(&mut hdr, "sub/hello.txt", &data[..])
            .unwrap();
        tb.finish().unwrap();
    }

    // Non-compressed-tar names must leave stage_dir untouched
    assert!(!is_compressed_tar_name("bundle.7z"));
    assert!(is_compressed_tar_name("release.tar.gz"));
    assert!(is_compressed_tar_name("release.tgz"));
    assert!(is_compressed_tar_name("release.tar.xz.001"));
    let opts = ExtractOptions::default();
    maybe_unpack_7z_staged_tar(&stage_dir, "bundle.7z", &opts, test_budget()).unwrap();
    assert!(inner_tar.is_file());

    // Compressed TAR name triggers stage-2 TAR unpack and removes the intermediate `.tar`
    maybe_unpack_7z_staged_tar(&stage_dir, "release.tar.gz", &opts, test_budget()).unwrap();
    assert!(
        !inner_tar.exists(),
        "intermediate .tar file should be removed"
    );
    assert_eq!(
        fs::read(stage_dir.join("sub/hello.txt")).unwrap(),
        b"two-stage-compressed-tar-contents!"
    );
}

#[test]
fn missing_middle_split_volume_and_zip_bomb_ratio_fail_closed() {
    let dir = tempdir().unwrap();

    // 1. Missing middle volume (.zip.001 + .zip.003 without .002) must fail closed
    let mut zip_bytes = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut zip_bytes));
        let fopts = zip::write::SimpleFileOptions::default();
        zw.start_file("payload.bin", fopts).unwrap();
        zw.write_all(&vec![0x5Au8; 16 * 1024]).unwrap();
        zw.finish().unwrap();
    }
    let third = zip_bytes.len() / 3;
    let p1 = dir.path().join("split.zip.001");
    let p3 = dir.path().join("split.zip.003");
    fs::write(&p1, &zip_bytes[..third]).unwrap();
    fs::write(&p3, &zip_bytes[third * 2..]).unwrap();

    let opts = ExtractOptions {
        disable_external_tools: true,
        ..Default::default()
    };
    let err = extract_archive(&p1, &opts).expect_err("split archive missing .002 must fail closed");
    assert!(
        !dir.path().join("split").join("payload.bin").exists(),
        "failed split extraction must not publish corrupt payload: {err}"
    );

    // 2. Zip bomb exceeding MAX_ARCHIVE_RATIO (200x) must abort cleanly
    let bomb_zip = dir.path().join("bomb.zip");
    {
        let f = File::create(&bomb_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let fopts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(9));
        zw.start_file("zeros.bin", fopts).unwrap();
        let chunk = vec![0u8; 64 * 1024];
        // 20 MiB of zeros compresses to ~20 KiB (~1000x > MAX_ARCHIVE_RATIO=200)
        for _ in 0..320 {
            zw.write_all(&chunk).unwrap();
        }
        zw.finish().unwrap();
    }
    let bomb_err = extract_archive(&bomb_zip, &opts)
        .expect_err("zip bomb exceeding ratio cap must fail closed");
    assert!(
        matches!(bomb_err, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb, got: {bomb_err:?}"
    );
}

#[test]
fn lying_header_zip_bomb_and_compressed_tar_bomb_abort_on_actual_bytes() {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use zip::write::SimpleFileOptions;

    let dir = tempdir().unwrap();

    // 1. Lying-header ZIP: real payload is 64 KiB, but we forge LFH & CD uncompressed_size = 16!
    let lying_zip_path = dir.path().join("lying.zip");
    {
        let mut raw_buf = std::io::Cursor::new(Vec::<u8>::new());
        {
            let mut zw = zip::ZipWriter::new(&mut raw_buf);
            let fopts = SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .compression_level(Some(9));
            zw.start_file("payload.bin", fopts).unwrap();
            zw.write_all(&vec![0x41u8; 64 * 1024]).unwrap();
            zw.finish().unwrap();
        }
        let mut zip_bytes = raw_buf.into_inner();
        // Patch LFH uncompressed_size at offset 22..26 -> 16 bytes
        assert_eq!(&zip_bytes[0..4], b"PK\x03\x04");
        zip_bytes[22..26].copy_from_slice(&16u32.to_le_bytes());
        // Patch Central Directory uncompressed_size at `cd_pos + 24..cd_pos + 28` -> 16 bytes
        let cd_pos = find_subslice(&zip_bytes, b"PK\x01\x02").expect("CD header");
        zip_bytes[cd_pos + 24..cd_pos + 28].copy_from_slice(&16u32.to_le_bytes());
        fs::write(&lying_zip_path, &zip_bytes).unwrap();
    }
    let dest_zip = dir.path().join("out_zip");
    fs::create_dir_all(&dest_zip).unwrap();
    let err_zip = safe_extract_zip(&lying_zip_path, &dest_zip, "", &None, None)
        .expect_err("lying-header ZIP exceeding declared uncompressed size MUST abort");
    assert!(
        matches!(err_zip, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb for lying-header ZIP, got: {err_zip:?}"
    );

    // 2. Compressed `.tar.gz` bomb: 20 MiB zeros compresses to ~25 KiB (>200x expansion!)
    let bomb_targz = dir.path().join("bomb.tar.gz");
    {
        let f = File::create(&bomb_targz).unwrap();
        let gz = GzEncoder::new(f, Compression::best());
        let mut tar_b = tar::Builder::new(gz);
        let mut hdr = tar::Header::new_gnu();
        let payload_len = 20 * 1024 * 1024u64;
        hdr.set_size(payload_len);
        hdr.set_mode(0o644);
        hdr.set_cksum();
        tar_b
            .append_data(
                &mut hdr,
                "zeros.bin",
                std::io::repeat(0u8).take(payload_len),
            )
            .unwrap();
        let gz = tar_b.into_inner().unwrap();
        gz.finish().unwrap();
    }
    let dest_tar = dir.path().join("out_tar");
    fs::create_dir_all(&dest_tar).unwrap();
    let err_tar = safe_extract_tar(&bomb_targz, &dest_tar, &None, None)
        .expect_err("compressed TAR bomb exceeding 200x expansion MUST abort");
    assert!(
        matches!(err_tar, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb for TAR bomb, got: {err_tar:?}"
    );
}

#[test]
fn zip_bomb_ratio_checks_disk_size_independently_of_inflated_compressed_sum() {
    use zip::write::SimpleFileOptions;

    let dir = tempdir().unwrap();

    // Build a 20 MiB zeros ZIP (~20 KiB on disk -> disk_limit ~4 MiB), then inflate the
    // Central Directory compressed_size field to 1 MiB (simulating overlapping entries where
    // total_compressed * 200 = 200 MiB > 20 MiB, while archive_disk_size * 200 = ~4 MiB < 20 MiB).
    let mut raw_buf = std::io::Cursor::new(Vec::<u8>::new());
    {
        let mut zw = zip::ZipWriter::new(&mut raw_buf);
        let fopts = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(9));
        zw.start_file("zeros.bin", fopts).unwrap();
        let chunk = vec![0u8; 64 * 1024];
        for _ in 0..320 {
            zw.write_all(&chunk).unwrap();
        }
        zw.finish().unwrap();
    }
    let mut zip_bytes = raw_buf.into_inner();
    let disk_size = zip_bytes.len() as u64;
    assert!(
        disk_size * MAX_ARCHIVE_EXPANSION_RATIO < 20 * 1024 * 1024,
        "test zip should be small enough to exceed disk_limit (disk_size={disk_size})"
    );
    // Patch Central Directory compressed_size at `cd_pos + 20..cd_pos + 24` to 1 MiB
    let cd_pos = find_subslice(&zip_bytes, b"PK\x01\x02").expect("CD header");
    zip_bytes[cd_pos + 20..cd_pos + 24].copy_from_slice(&(1024 * 1024u32).to_le_bytes());

    let dest = dir.path().join("out_overlap");
    fs::create_dir_all(&dest).unwrap();
    let err = safe_extract_zip_reader(std::io::Cursor::new(zip_bytes), &dest, "", &None, None)
        .expect_err("ZIP exceeding archive_disk_size * 200 MUST be rejected upfront");
    assert!(
        matches!(err, ArchiveError::ArchiveBomb(_)),
        "expected upfront ArchiveError::ArchiveBomb rejection, got: {err:?}"
    );
    assert!(
        err.to_string().contains("ratio limit"),
        "expected upfront ratio limit rejection (not mid-extraction), got: {err}"
    );
    assert!(
        fs::read_dir(&dest).unwrap().next().is_none(),
        "upfront disk_limit check must reject before creating any extracted file"
    );
}

#[test]
fn archive_bomb_never_falls_back_to_external_clis_and_cli_validators_enforce_bomb_limits() {
    let dir = tempdir().unwrap();

    // 1. Native ZIP bomb with `disable_external_tools: false` MUST return ArchiveBomb immediately
    //    and NEVER fall through to system 7z/unzip/bsdtar!
    let bomb_zip = dir.path().join("no_fallback_bomb.zip");
    {
        let f = File::create(&bomb_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let fopts = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(9));
        zw.start_file("zeros.bin", fopts).unwrap();
        let chunk = vec![0u8; 64 * 1024];
        for _ in 0..320 {
            zw.write_all(&chunk).unwrap();
        }
        zw.finish().unwrap();
    }
    let err = extract_archive(
        &bomb_zip,
        &ExtractOptions {
            disable_external_tools: false,
            ..Default::default()
        },
    )
    .expect_err("ZIP bomb must abort even when external CLIs are enabled");
    assert!(
        matches!(err, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb without CLI fallback, got: {err:?}"
    );
    assert!(
        !dir.path().join("no_fallback_bomb").exists(),
        "bomb extraction must not create destination folder"
    );

    // 2. All 4 CLI pre-listing validators MUST reject declared uncompressed bombs with ArchiveBomb!
    let tiny_budget = ArchiveBudget::for_archive(1024); // 1 KiB -> 200 KiB budget, 16 MiB floor
    let bomb_sz: u64 = 20 * 1024 * 1024;
    assert!(matches!(
        validate_7z_slt_listing(
            &format!("----------\nPath = bomb.bin\nSize = {bomb_sz}\nAttributes = -rw-r--r--\n"),
            dir.path(),
            tiny_budget
        ),
        Err(ArchiveError::ArchiveBomb(_))
    ));
    assert!(matches!(
        validate_unrar_vt_listing(
            &format!("        Name: bomb.bin\n        Type: File\n        Size: {bomb_sz}\n"),
            dir.path(),
            tiny_budget
        ),
        Err(ArchiveError::ArchiveBomb(_))
    ));
    assert!(matches!(
        validate_bsdtar_listing(
            &format!("-rw-r--r--  0 user group {bomb_sz} Dec 23 15:00 bomb.bin\n"),
            "bomb.bin\n",
            dir.path(),
            tiny_budget
        ),
        Err(ArchiveError::ArchiveBomb(_))
    ));
    assert!(matches!(
        validate_unzip_zipinfo_listing(
            &format!("-rw-r--r--  3.0 unx {bomb_sz} tx defN 26-Dec-23 15:00 bomb.bin\n"),
            "bomb.bin\n",
            dir.path(),
            tiny_budget
        ),
        Err(ArchiveError::ArchiveBomb(_))
    ));

    // 3. Multi-volume split RAR continuation entries (`Ratio: <--`) must NOT double-count Size
    let split_rar_ok = "\
Archive: part1.rar\n\
Details: RAR 5, volume\n\
\n\
    Name: big.bin\n\
    Type: File\n\
    Size: 10000000\n\
   Ratio: -->\n\
\n\
Archive: part2.rar\n\
Details: RAR 5, volume\n\
\n\
    Name: big.bin\n\
    Type: File\n\
    Size: 10000000\n\
   Ratio: <--\n";
    let sum = validate_unrar_vt_listing(split_rar_ok, dir.path(), tiny_budget)
        .unwrap()
        .unwrap();
    assert_eq!(
        sum, 10_000_000,
        "split continuation must not double-count Size"
    );
}

#[cfg(unix)]
#[test]
fn unrar_cli_fails_closed_when_vt_falls_back_to_nonempty_lb() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();
    let x_ran = dir.path().join("unrar_x_ran.flag");
    let mock_unrar = dir.path().join("unrar");
    let script = format!(
        "#!/bin/sh\n\
         if [ \"$1\" = \"vt\" ]; then\n\
           echo 'UNRAR 7.30 freeware'\n\
           echo 'Archive: opaque.rar'\n\
           exit 0\n\
         fi\n\
         if [ \"$1\" = \"lb\" ]; then\n\
           echo 'huge_unbounded.bin'\n\
           exit 0\n\
         fi\n\
         touch '{}'\n\
         exit 0\n",
        x_ran.display()
    );
    fs::write(&mock_unrar, script).unwrap();
    fs::set_permissions(&mock_unrar, fs::Permissions::from_mode(0o755)).unwrap();

    let src = dir.path().join("opaque.rar");
    fs::write(&src, b"dummy").unwrap();
    let dest = dir.path().join("out");
    fs::create_dir_all(&dest).unwrap();

    let err = run_unrar_cli(&mock_unrar, &src, &dest, "", &None, test_budget())
        .expect_err("unrar lb fallback with non-empty archive must fail closed");
    assert!(
        matches!(err, ArchiveError::Failed(_)),
        "expected clear Failed error on unrar lb fallback, got: {err:?}"
    );
    assert!(
        !x_ran.exists(),
        "unrar x must NEVER run when technical vt listing lacked entry sizes"
    );
}

#[test]
fn nested_archive_unwrapping_enforces_root_budget_across_layers() {
    let dir = tempdir().unwrap();

    // Build inner.zip (~10 KiB compressed -> 10 MiB uncompressed) AND store a 10 MiB uncompressed
    // inner.zip (Wait: to make inner.zip itself 10 MiB on disk while outer.zip is ~30 KiB,
    // store inner.zip with `CompressionMethod::Stored` inside inner? No: store `zeros.bin`
    // deflated to ~10 KiB + 9 MiB of zeros inside inner? Even simpler:
    // inner.zip = deflated 18 MiB zeros? Wait: inner alone would hit 16 MiB.
    // To specifically test that layer 0 + layer 1 cumulative bytes are enforced against
    // outer.zip's disk size:
    // - Layer 1 (`inner.zip`, stored with Store/zeros padding so inner.zip is 10 MiB on disk
    //   containing a 10 MiB file -> inner alone is 1x ratio and < 16 MiB floor!).
    // - Layer 0 (`outer.zip`, Deflated level 9): compresses 10 MiB `inner.zip` down to ~20 KiB!
    //   Layer 0 extracts 10 MiB (< 16 MiB floor, passes!).
    //   Layer 1 extracts 10 MiB (individually < 16 MiB floor and 1x of inner.zip's 10 MiB,
    //   so a reset per-layer budget would ALLOW it!).
    //   With cumulative root budget: 10 MiB + 10 MiB = 20 MiB >= 16 MiB AND > 20 KiB * 200 (4 MiB)
    //   -> MUST FAIL with ArchiveError::ArchiveBomb!
    let inner_zip_bytes = {
        let mut cur = io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur);
            let opts_store =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            zw.start_file("payload.bin", opts_store).unwrap();
            let chunk = vec![0u8; 64 * 1024];
            for _ in 0..160 {
                // 10 MiB stored zeros (so inner.zip itself is ~10 MiB -> 1x ratio!)
                zw.write_all(&chunk).unwrap();
            }
            zw.finish().unwrap();
        }
        cur.into_inner()
    };
    assert!(inner_zip_bytes.len() >= 10 * 1024 * 1024 && inner_zip_bytes.len() < 11 * 1024 * 1024);

    let outer_zip = dir.path().join("nested_bomb.zip");
    {
        let f = File::create(&outer_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        let opts_best = SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(9));
        zw.start_file("inner.zip", opts_best).unwrap();
        zw.write_all(&inner_zip_bytes).unwrap();
        zw.finish().unwrap();
    }
    let outer_disk_size = fs::metadata(&outer_zip).unwrap().len();
    assert!(
        outer_disk_size * MAX_ARCHIVE_EXPANSION_RATIO < 16 * 1024 * 1024,
        "outer.zip should compress to a few KiB (got {outer_disk_size} bytes)"
    );

    let err = extract_archive(
        &outer_zip,
        &ExtractOptions {
            disable_external_tools: true,
            ..Default::default()
        },
    )
    .expect_err("nested archive exceeding cumulative root 200x budget MUST fail");
    assert!(
        matches!(err, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb on nested layer, got: {err:?}"
    );
}

#[test]
fn tar_bounded_decompressor_rejects_pre_entry_longname_and_zero_padding_bombs() {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let dir = tempdir().unwrap();

    // Build a `.tar.gz` containing a 20 MiB GNU LongName (`L`) metadata entry followed by a
    // tiny 4-byte regular file. Without `BoundedDecompressReader`, `tar::Archive::entries()`
    // allocates and decompresses all 20 MiB of LongName bytes BEFORE yielding the first entry!
    let longname_bomb = dir.path().join("longname_bomb.tar.gz");
    {
        let f = File::create(&longname_bomb).unwrap();
        let mut gz = GzEncoder::new(f, Compression::best());
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(tar::EntryType::GNULongName);
        let bomb_len = 20 * 1024 * 1024u64;
        hdr.set_size(bomb_len);
        hdr.set_mode(0o644);
        hdr.set_path("././@LongLink").unwrap();
        hdr.set_cksum();
        gz.write_all(hdr.as_bytes()).unwrap();
        let block = vec![b'a'; 64 * 1024];
        for _ in 0..320 {
            gz.write_all(&block).unwrap();
        }
        // Append EOF zero blocks
        gz.write_all(&[0u8; 1024]).unwrap();
        gz.finish().unwrap();
    }
    let dest = dir.path().join("out_longname");
    fs::create_dir_all(&dest).unwrap();
    let err = safe_extract_tar(&longname_bomb, &dest, &None, None)
        .expect_err("pre-entry TAR GNU LongName bomb MUST abort via BoundedDecompressReader");
    assert!(
        matches!(err, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb on pre-entry TAR bomb, got: {err:?}"
    );
}

#[test]
fn sevenz_bomb_and_early_stop_return_typed_errors() {
    let dir = tempdir().unwrap();
    let bomb_7z = dir.path().join("bomb.7z");
    {
        let mut sw = sevenz_rust2::ArchiveWriter::create(&bomb_7z).unwrap();
        // 20 MiB of zeros compresses to a few KiB in LZMA2 (>200x expansion)
        sw.push_archive_entry(
            ArchiveEntry::new_file("zeros.bin"),
            Some(std::io::repeat(0u8).take(20 * 1024 * 1024)),
        )
        .unwrap();
        sw.finish().unwrap();
    }
    let err = extract_archive(
        &bomb_7z,
        &ExtractOptions {
            disable_external_tools: false,
            ..Default::default()
        },
    )
    .expect_err("7z bomb must fail closed without falling back to external 7z CLI");
    assert!(
        matches!(err, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb for 7z bomb, got: {err:?}"
    );
}

#[test]
fn xz_4gib_dictionary_bomb_rejected_without_allocation_in_tar_and_zip() {
    let dir = tempdir().unwrap();

    // 24-byte valid XZ Stream Header + Block Header declaring LZMA2 props=40 (0x28),
    // which specifies a 4 GiB - 1 byte (0xFFFF_FFFF) dictionary!
    const XZ_4GIB_DICT_HDR: &[u8] = &[
        0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, 0x00, 0x01, 0x69, 0x22, 0xDE, 0x36, 0x02, 0x00, 0x21,
        0x01, 0x28, 0x00, 0x00, 0x00, 0xE6, 0xA0, 0x11, 0xB3,
    ];

    // 1. `.tar.xz`: MUST fail closed with ArchiveBomb (never allocate 4 GiB, never fall back!)
    let bomb_tar_xz = dir.path().join("dict_bomb.tar.xz");
    fs::write(&bomb_tar_xz, XZ_4GIB_DICT_HDR).unwrap();
    let dest_tar = dir.path().join("out_tar_xz");
    fs::create_dir_all(&dest_tar).unwrap();
    let err_tar = safe_extract_tar(&bomb_tar_xz, &dest_tar, &None, None)
        .expect_err("4 GiB LZMA2 dictionary in .tar.xz MUST fail closed");
    assert!(
        matches!(err_tar, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb for 4 GiB .tar.xz dict, got: {err_tar:?}"
    );
    let err_tar_top = extract_archive(
        &bomb_tar_xz,
        &ExtractOptions {
            disable_external_tools: false,
            ..Default::default()
        },
    )
    .expect_err("extract_archive must not fall back to external CLIs on XZ dict bomb");
    assert!(
        matches!(err_tar_top, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb from extract_archive for .tar.xz, got: {err_tar_top:?}"
    );

    // Helper to build a single-file ZIP with raw payload patched to CompressionMethod::Xz (95)
    let make_xz_zip =
        |name: &str, raw_xz: &[u8], uncomp_len: u32, crc32: u32, encrypted: bool| -> Vec<u8> {
            let mut cur = io::Cursor::new(Vec::<u8>::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                let fopts =
                    SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
                zw.start_file(name, fopts).unwrap();
                zw.write_all(raw_xz).unwrap();
                zw.finish().unwrap();
            }
            let mut bytes = cur.into_inner();
            assert_eq!(&bytes[0..4], b"PK\x03\x04");
            let cd_pos = find_subslice(&bytes, b"PK\x01\x02").expect("CD header");
            // Patch compression method (LFH +8..10, CD +10..12) to 95 (Xz)
            bytes[8..10].copy_from_slice(&95u16.to_le_bytes());
            bytes[cd_pos + 10..cd_pos + 12].copy_from_slice(&95u16.to_le_bytes());
            // Patch CRC32 (LFH +14..18, CD +16..20) and uncompressed size (LFH +22..26, CD +24..28)
            bytes[14..18].copy_from_slice(&crc32.to_le_bytes());
            bytes[cd_pos + 16..cd_pos + 20].copy_from_slice(&crc32.to_le_bytes());
            bytes[22..26].copy_from_slice(&uncomp_len.to_le_bytes());
            bytes[cd_pos + 24..cd_pos + 28].copy_from_slice(&uncomp_len.to_le_bytes());
            if encrypted {
                // Set general-purpose bit 0 (encrypted) in LFH +6..8 and CD +8..10
                bytes[6] |= 0x01;
                bytes[cd_pos + 8] |= 0x01;
            }
            bytes
        };

    // 2. `.zip` (`CompressionMethod::Xz`): 4 GiB dict MUST fail closed with ArchiveBomb!
    let bomb_zip = dir.path().join("dict_bomb_xz.zip");
    fs::write(
        &bomb_zip,
        make_xz_zip("payload.bin", XZ_4GIB_DICT_HDR, 16, 0, false),
    )
    .unwrap();
    let dest_zip = dir.path().join("out_zip_xz");
    fs::create_dir_all(&dest_zip).unwrap();
    let err_zip = safe_extract_zip(&bomb_zip, &dest_zip, "", &None, None)
        .expect_err("4 GiB LZMA2 dictionary in XZ-compressed ZIP MUST fail closed");
    assert!(
        matches!(err_zip, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb for 4 GiB XZ ZIP dict, got: {err_zip:?}"
    );

    // 3. Valid normal XZ-compressed ZIP entry extracts cleanly and verifies IEEE CRC32!
    const VALID_XZ_HELLO: &[u8] = &[
        253, 55, 122, 88, 90, 0, 0, 4, 230, 214, 180, 70, 2, 0, 33, 1, 22, 0, 0, 0, 116, 47, 229,
        163, 1, 0, 11, 104, 101, 108, 108, 111, 32, 120, 122, 32, 122, 105, 112, 0, 97, 74, 57,
        208, 187, 124, 97, 164, 0, 1, 36, 12, 166, 24, 216, 216, 31, 182, 243, 125, 1, 0, 0, 0, 0,
        4, 89, 90,
    ];
    let valid_zip = dir.path().join("valid_xz.zip");
    fs::write(
        &valid_zip,
        make_xz_zip("hello.txt", VALID_XZ_HELLO, 12, 0x8a8f_6f8e, false),
    )
    .unwrap();
    let dest_ok = dir.path().join("out_zip_xz_ok");
    fs::create_dir_all(&dest_ok).unwrap();
    safe_extract_zip(&valid_zip, &dest_ok, "", &None, None)
        .expect("valid XZ-compressed ZIP entry must extract cleanly");
    assert_eq!(
        fs::read(dest_ok.join("hello.txt")).unwrap(),
        b"hello xz zip"
    );

    // 4. Corrupted CRC32 on XZ ZIP entry MUST fail
    let bad_crc_zip = dir.path().join("bad_crc_xz.zip");
    fs::write(
        &bad_crc_zip,
        make_xz_zip("hello.txt", VALID_XZ_HELLO, 12, 0xdead_beef, false),
    )
    .unwrap();
    let dest_bad_crc = dir.path().join("out_zip_xz_bad_crc");
    fs::create_dir_all(&dest_bad_crc).unwrap();
    let err_crc = safe_extract_zip(&bad_crc_zip, &dest_bad_crc, "", &None, None)
        .expect_err("corrupted CRC32 on XZ ZIP entry must fail");
    assert!(
        matches!(err_crc, ArchiveError::Failed(ref m) if m.contains("CRC32")),
        "expected CRC32 failure, got: {err_crc:?}"
    );

    // 5. Encrypted XZ-compressed ZIP entry MUST fail closed
    let enc_xz_zip = dir.path().join("enc_xz.zip");
    fs::write(
        &enc_xz_zip,
        make_xz_zip("secret.txt", VALID_XZ_HELLO, 12, 0x8a8f_6f8e, true),
    )
    .unwrap();
    let dest_enc = dir.path().join("out_zip_xz_enc");
    fs::create_dir_all(&dest_enc).unwrap();
    let err_enc = safe_extract_zip(&enc_xz_zip, &dest_enc, "pw", &None, None)
        .expect_err("encrypted XZ ZIP entry must fail closed");
    assert!(
        matches!(err_enc, ArchiveError::ArchiveBomb(ref m) if m.contains("Encrypted XZ")),
        "expected ArchiveBomb for encrypted XZ, got: {err_enc:?}"
    );
    let err_enc_full = extract_archive(
        &enc_xz_zip,
        &ExtractOptions {
            passwords: vec!["pw".into()],
            disable_external_tools: false,
            ..Default::default()
        },
    )
    .expect_err("extract_archive MUST NOT fall back to CLIs on encrypted XZ ZIP");
    assert!(
        matches!(err_enc_full, ArchiveError::ArchiveBomb(ref m) if m.contains("Encrypted XZ")),
        "expected ArchiveBomb from extract_archive on encrypted XZ ZIP, got: {err_enc_full:?}"
    );
}

#[test]
fn validate_7z_slt_supports_single_stream_without_path_and_rejects_blank_file_size() {
    let dir = tempdir().unwrap();

    // 1. Valid `Type = xz` single-stream listing without `Path = ` MUST pass within budget
    let xz_slt = "\
7-Zip 26.06 (x64)\n\
--\n\
Path = /tmp/release.tar.xz\n\
Type = xz\n\
Physical Size = 12345678\n\
Method = LZMA2:24 CRC64\n\
\n\
----------\n\
Size = 56535040\n\
Packed Size = 12345678\n\
Method = LZMA2:24 CRC64\n";
    let budget_ok = ArchiveBudget::for_archive(12_345_678);
    let parsed = validate_7z_slt_listing(xz_slt, dir.path(), budget_ok)
        .expect("valid single-stream Type = xz listing without Path must pass");
    assert_eq!(parsed, 56_535_040);

    // Same listing against a tiny 1 KiB archive budget MUST still trip ArchiveBomb
    assert!(matches!(
        validate_7z_slt_listing(xz_slt, dir.path(), test_budget()),
        Err(ArchiveError::ArchiveBomb(_))
    ));

    // 2. Blank `Size = ` on non-directory `Type = zstd` (and `Type = bzip2`) MUST fail closed
    let zstd_blank_size = "\
--\n\
Path = /tmp/release.tar.zst\n\
Type = zstd\n\
\n\
----------\n\
Size = \n\
Packed Size = 4096\n";
    assert!(matches!(
        validate_7z_slt_listing(zstd_blank_size, dir.path(), budget_ok),
        Err(ArchiveError::Failed(_))
    ));

    // 3. Valid directory entries (`Folder = +` or `Attributes = D...`) with blank/omitted Size MUST pass
    let dir_entries = "\
--\n\
Path = /tmp/sample.7z\n\
Type = 7z\n\
\n\
----------\n\
Path = sub_a\n\
Folder = +\n\
Size = \n\
Attributes = D drwxr-xr-x\n\
\n\
Path = sub_b\n\
Attributes = D_drwxr-xr-x\n\
\n\
Path = sub_a/file.txt\n\
Size = 42\n\
Attributes = A -rw-r--r--\n";
    let total = validate_7z_slt_listing(dir_entries, dir.path(), test_budget())
        .expect("directory entries without Size must remain allowed");
    assert_eq!(total, 42);
}

#[test]
fn validate_unrar_vt_rejects_unknown_question_mark_and_missing_file_size() {
    let dir = tempdir().unwrap();

    // 1. RAR5 `Size: ?` (`FHFL_UNPUNKNOWN`) on `Type: File` MUST fail closed with ArchiveBomb
    let rar_unknown_size = "\
Archive: unknown.rar\n\
Details: RAR 5\n\
\n\
    Name: payload.bin\n\
    Type: File\n\
    Size: ?\n\
 Packed size: 512\n\
  Attributes: -rw-r--r--\n";
    assert!(matches!(
        validate_unrar_vt_listing(rar_unknown_size, dir.path(), test_budget()),
        Err(ArchiveError::ArchiveBomb(_))
    ));

    // 2. Omitted `Size:` on non-continuation `Type: File` MUST fail closed with ArchiveBomb
    let rar_missing_size = "\
Archive: missing.rar\n\
Details: RAR 5\n\
\n\
    Name: payload.bin\n\
    Type: File\n\
 Packed size: 512\n";
    assert!(matches!(
        validate_unrar_vt_listing(rar_missing_size, dir.path(), test_budget()),
        Err(ArchiveError::ArchiveBomb(_))
    ));

    // 3. `Type: Directory` without `Size:` remains allowed
    let rar_dir_only = "\
Archive: dirs.rar\n\
Details: RAR 5\n\
\n\
    Name: docs\n\
    Type: Directory\n\
  Attributes: drwxr-xr-x\n";
    assert_eq!(
        validate_unrar_vt_listing(rar_dir_only, dir.path(), test_budget()).unwrap(),
        Some(0)
    );
}

#[test]
fn archive_member_path_handles_extended_win32_reserved_devices() {
    let dir = tempdir().unwrap();
    for name in [
        "COM0.txt",
        "LPT\u{00B9}.dat",
        "sub/COM0.txt",
        "sub/LPT\u{00B9}.dat",
    ] {
        // CLI validator rejects unconditionally across all platforms
        assert!(
            matches!(
                validate_cli_archive_member_path(name, dir.path()),
                Err(ArchiveError::UnsafePath(_))
            ),
            "validate_cli_archive_member_path must reject extended Win32 device: {name}"
        );
        // Windows native sanitizer prefixes `_` on the reserved component
        let sanitized = sanitize_archive_member_path(name, dir.path(), true).unwrap();
        let leaf = sanitized.file_name().unwrap().to_string_lossy();
        assert!(
            leaf.starts_with('_'),
            "expected leading '_' for Windows-sanitized {name}, got {sanitized:?}"
        );
    }
}

#[test]
fn zip_lzma_huge_dictionary_bomb_rejected_and_legit_lzma_extracts() {
    let dir = tempdir().unwrap();

    // Helper to build a single-file ZIP whose stored payload is patched to
    // `CompressionMethod::Lzma` (method 14).
    let make_lzma_zip = |name: &str, raw_lzma: &[u8], uncomp_len: u32, crc32: u32| -> Vec<u8> {
        let mut cur = io::Cursor::new(Vec::<u8>::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cur);
            let fopts =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            zw.start_file(name, fopts).unwrap();
            zw.write_all(raw_lzma).unwrap();
            zw.finish().unwrap();
        }
        let mut bytes = cur.into_inner();
        assert_eq!(&bytes[0..4], b"PK\x03\x04");
        let cd_pos = find_subslice(&bytes, b"PK\x01\x02").expect("CD header");
        // Patch compression method (LFH +8..10, CD +10..12) to 14 (Lzma)
        bytes[8..10].copy_from_slice(&14u16.to_le_bytes());
        bytes[cd_pos + 10..cd_pos + 12].copy_from_slice(&14u16.to_le_bytes());
        // Patch CRC32 (LFH +14..18, CD +16..20) and uncompressed size (LFH +22..26, CD +24..28)
        bytes[14..18].copy_from_slice(&crc32.to_le_bytes());
        bytes[cd_pos + 16..cd_pos + 20].copy_from_slice(&crc32.to_le_bytes());
        bytes[22..26].copy_from_slice(&uncomp_len.to_le_bytes());
        bytes[cd_pos + 24..cd_pos + 28].copy_from_slice(&uncomp_len.to_le_bytes());
        bytes
    };

    // Helper to build an AES-256 encrypted single-file ZIP whose `0x9901` AES extra field
    // actual compression method is patched from Stored (0) to Lzma (14).
    let make_aes_lzma_zip =
        |name: &str, raw_lzma: &[u8], uncomp_len: u32, crc32: u32, password: &str| -> Vec<u8> {
            let mut cur = io::Cursor::new(Vec::<u8>::new());
            {
                let mut zw = zip::ZipWriter::new(&mut cur);
                let fopts = SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored)
                    .with_aes_encryption(zip::AesMode::Aes256, password);
                zw.start_file(name, fopts).unwrap();
                zw.write_all(raw_lzma).unwrap();
                zw.finish().unwrap();
            }
            let mut bytes = cur.into_inner();
            assert_eq!(&bytes[0..4], b"PK\x03\x04");
            let cd_pos = find_subslice(&bytes, b"PK\x01\x02").expect("CD header");
            // Patch uncompressed size (LFH +22..26, CD +24..28)
            bytes[22..26].copy_from_slice(&uncomp_len.to_le_bytes());
            bytes[cd_pos + 24..cd_pos + 28].copy_from_slice(&uncomp_len.to_le_bytes());
            // Patch actual_compression_method in both LFH and CD AES extra fields (0x9901, len=7),
            // handling both AE-1 (ver=1, CRC checked) and AE-2 (ver=2, CRC=0).
            let hdr_needle = [0x01u8, 0x99, 0x07, 0x00];
            let mut patched = 0usize;
            let mut is_ae1 = false;
            let mut search_from = 0usize;
            while let Some(rel) = find_subslice(&bytes[search_from..], &hdr_needle) {
                let pos = search_from + rel;
                if pos + 11 <= bytes.len()
                    && &bytes[pos + 6..pos + 9] == b"AE\x03"
                    && bytes[pos + 9..pos + 11] == [0x00, 0x00]
                {
                    if bytes[pos + 4..pos + 6] == [0x01, 0x00] {
                        is_ae1 = true;
                    }
                    bytes[pos + 9..pos + 11].copy_from_slice(&14u16.to_le_bytes());
                    patched += 1;
                }
                search_from = pos + hdr_needle.len();
            }
            assert_eq!(patched, 2, "expected both LFH and CD AES extra fields");
            if is_ae1 {
                bytes[14..18].copy_from_slice(&crc32.to_le_bytes());
                bytes[cd_pos + 16..cd_pos + 20].copy_from_slice(&crc32.to_le_bytes());
            }
            bytes
        };

    // 1. Unencrypted ZIP LZMA bomb declaring a 512 MiB dictionary (> 256 MiB limit)
    let mut bomb_512m = Vec::with_capacity(14);
    bomb_512m.extend_from_slice(&[9, 20]); // LZMA SDK version
    bomb_512m.extend_from_slice(&5u16.to_le_bytes()); // props size = 5
    bomb_512m.push(0x5d); // valid props (lc=3, lp=0, pb=2)
    bomb_512m.extend_from_slice(&(512u32 * 1024 * 1024).to_le_bytes()); // 512 MiB dict
    bomb_512m.extend_from_slice(&[0u8; 5]); // range coder init bytes
    let bomb_512m_zip = make_lzma_zip("bomb.bin", &bomb_512m, 16, 0);

    let dest_512m = dir.path().join("out_lzma_512m");
    fs::create_dir_all(&dest_512m).unwrap();
    let err_reader = safe_extract_zip_reader(
        io::Cursor::new(bomb_512m_zip.clone()),
        &dest_512m,
        "",
        &None,
        None,
    )
    .expect_err("512 MiB LZMA dictionary in ZIP MUST fail closed");
    assert!(
        matches!(err_reader, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb for 512 MiB LZMA dict, got: {err_reader:?}"
    );

    // Top-level extract_archive MUST return ArchiveBomb without attempting CLI fallback
    let bomb_512m_path = dir.path().join("lzma_512m_bomb.zip");
    fs::write(&bomb_512m_path, &bomb_512m_zip).unwrap();
    let err_top = extract_archive(
        &bomb_512m_path,
        &ExtractOptions {
            passwords: vec!["unused".into()],
            disable_external_tools: false,
            ..Default::default()
        },
    )
    .expect_err("extract_archive MUST NOT fall back to external CLIs on LZMA dict bomb");
    assert!(
        matches!(err_top, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb from extract_archive, got: {err_top:?}"
    );

    // 2. Unencrypted ZIP LZMA bomb declaring dict_size = u32::MAX (> DICT_SIZE_MAX)
    let mut bomb_4g = vec![9, 20, 5, 0, 0x5d];
    bomb_4g.extend_from_slice(&u32::MAX.to_le_bytes());
    bomb_4g.extend_from_slice(&[0u8; 5]);
    let bomb_4g_zip = make_lzma_zip("bomb4g.bin", &bomb_4g, 16, 0);
    let dest_4g = dir.path().join("out_lzma_4g");
    fs::create_dir_all(&dest_4g).unwrap();
    let err_4g = safe_extract_zip_reader(io::Cursor::new(bomb_4g_zip), &dest_4g, "", &None, None)
        .expect_err("4 GiB - 1 LZMA dictionary in ZIP MUST fail closed");
    assert!(
        matches!(err_4g, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb for u32::MAX LZMA dict, got: {err_4g:?}"
    );

    // 3. Malformed (non-bomb) ZIP LZMA headers return ArchiveError::Failed
    let mut bad_props_size = vec![9, 20, 4, 0, 0x5d];
    bad_props_size.extend_from_slice(&4096u32.to_le_bytes());
    let dest_bad = dir.path().join("out_lzma_bad");
    fs::create_dir_all(&dest_bad).unwrap();
    let err_ps = safe_extract_zip_reader(
        io::Cursor::new(make_lzma_zip("bad_ps.bin", &bad_props_size, 16, 0)),
        &dest_bad,
        "",
        &None,
        None,
    )
    .expect_err("invalid LZMA properties size must fail");
    assert!(
        matches!(err_ps, ArchiveError::Failed(_)),
        "expected Failed for malformed LZMA props size, got: {err_ps:?}"
    );

    let mut bad_props_byte = vec![9, 20, 5, 0, 225];
    bad_props_byte.extend_from_slice(&4096u32.to_le_bytes());
    let err_pb = safe_extract_zip_reader(
        io::Cursor::new(make_lzma_zip("bad_pb.bin", &bad_props_byte, 16, 0)),
        &dest_bad,
        "",
        &None,
        None,
    )
    .expect_err("invalid LZMA props byte (> 224) must fail");
    assert!(
        matches!(err_pb, ArchiveError::Failed(_)),
        "expected Failed for invalid LZMA props byte, got: {err_pb:?}"
    );

    // 4. Legitimate small ZIP LZMA entry (8 MiB dict, props=0x5d -> "Hello, world!")
    const VALID_ZIP_LZMA_HELLO: &[u8] = &[
        // ZIP LZMA header: version (9.20), props_size (5), props (93=0x5d), dict_size (8 MiB)
        9, 20, 5, 0, 93, 0, 0, 128, 0,
        // Raw LZMA compressed stream for b"Hello, world!" (with EOS marker)
        0, 36, 25, 73, 152, 111, 22, 2, 140, 232, 230, 91, 177, 71, 198, 206, 183, 99, 255, 255, 60,
        172, 0, 0,
    ];
    let mut crc = flate2::Crc::new();
    crc.update(b"Hello, world!");
    let hello_crc = crc.sum();
    let valid_lzma_zip = make_lzma_zip("hello.txt", VALID_ZIP_LZMA_HELLO, 13, hello_crc);

    let dest_ok = dir.path().join("out_lzma_ok");
    fs::create_dir_all(&dest_ok).unwrap();
    safe_extract_zip_reader(
        io::Cursor::new(valid_lzma_zip.clone()),
        &dest_ok,
        "",
        &None,
        None,
    )
    .expect("legitimate ZIP LZMA entry must extract cleanly");
    assert_eq!(
        fs::read(dest_ok.join("hello.txt")).unwrap(),
        b"Hello, world!"
    );

    let valid_lzma_path = dir.path().join("valid_lzma.zip");
    fs::write(&valid_lzma_path, &valid_lzma_zip).unwrap();
    let extracted_dir = extract_archive(
        &valid_lzma_path,
        &ExtractOptions {
            disable_external_tools: true,
            ..Default::default()
        },
    )
    .expect("extract_archive must extract legitimate ZIP LZMA archive cleanly")
    .expect("extract_archive must return destination directory");
    assert_eq!(
        fs::read(extracted_dir.join("hello.txt")).unwrap(),
        b"Hello, world!"
    );

    // 5. AES-256 encrypted legitimate small ZIP LZMA entry still works with right password
    let enc_ok_zip = make_aes_lzma_zip("secret.txt", VALID_ZIP_LZMA_HELLO, 13, hello_crc, "pw123");
    let dest_enc_ok = dir.path().join("out_lzma_enc_ok");
    fs::create_dir_all(&dest_enc_ok).unwrap();
    assert!(matches!(
        safe_extract_zip_reader(
            io::Cursor::new(enc_ok_zip.clone()),
            &dest_enc_ok,
            "wrong",
            &None,
            None,
        ),
        Err(ArchiveError::WrongPassword(_))
    ));
    safe_extract_zip_reader(
        io::Cursor::new(enc_ok_zip),
        &dest_enc_ok,
        "pw123",
        &None,
        None,
    )
    .expect("encrypted legitimate small ZIP LZMA entry must extract cleanly");
    assert_eq!(
        fs::read(dest_enc_ok.join("secret.txt")).unwrap(),
        b"Hello, world!"
    );

    // 6. AES-256 encrypted ZIP LZMA entry whose decrypted header has dict_size = u32::MAX
    //    MUST map `zf.read(...)`'s "dict size too large" error to ArchiveBomb (never CLI fallback)
    let enc_bomb_zip = make_aes_lzma_zip("enc_bomb.bin", &bomb_4g, 16, 0, "pw123");
    let dest_enc_bomb = dir.path().join("out_lzma_enc_bomb");
    fs::create_dir_all(&dest_enc_bomb).unwrap();
    let err_enc_bomb = safe_extract_zip_reader(
        io::Cursor::new(enc_bomb_zip),
        &dest_enc_bomb,
        "pw123",
        &None,
        None,
    )
    .expect_err("encrypted ZIP LZMA entry with dict_size > DICT_SIZE_MAX must return ArchiveBomb");
    assert!(
        matches!(err_enc_bomb, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb on encrypted LZMA dict bomb, got: {err_enc_bomb:?}"
    );

    // 7. Encrypted LZMA declared-size memory bound and OOM error classifier boundaries
    assert!(zip_encrypted_lzma_within_mem_limit(0));
    assert!(zip_encrypted_lzma_within_mem_limit(16));
    assert!(zip_encrypted_lzma_within_mem_limit(64 * 1024 * 1024));
    assert!(!zip_encrypted_lzma_within_mem_limit(256 * 1024 * 1024));
    assert!(!zip_encrypted_lzma_within_mem_limit(300 * 1024 * 1024));
    assert!(!zip_encrypted_lzma_within_mem_limit(u64::MAX));

    assert!(is_decompressor_oom_or_mem_limit_io(&io::Error::new(
        io::ErrorKind::OutOfMemory,
        "alloc failed"
    )));
    assert!(is_decompressor_oom_or_mem_limit_io(&io::Error::new(
        io::ErrorKind::InvalidInput,
        "i/o error: dict size too large"
    )));
    assert!(is_decompressor_oom_or_mem_limit_io(&io::Error::other(
        "Frame requires too much memory for decoding"
    )));
    assert!(!is_decompressor_oom_or_mem_limit_io(&io::Error::new(
        io::ErrorKind::InvalidData,
        "Invalid checksum"
    )));
}

#[test]
fn tar_zst_excessive_window_log_fails_closed_as_archive_bomb() {
    let dir = tempdir().unwrap();
    let zst_path = dir.path().join("bomb.tar.zst");
    // Minimal RFC 8878 Zstd frame header with Window_Descriptor = 0xA8 (Exponent=21 =>
    // windowLog=31 => 2 GiB, exceeding ZSTD_WINDOWLOG_LIMIT_DEFAULT=27) + empty last block.
    let frame_window_log_31: &[u8] = &[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0xA8, 0x01, 0x00, 0x00];
    fs::write(&zst_path, frame_window_log_31).unwrap();
    let err = extract_archive(
        &zst_path,
        &ExtractOptions {
            disable_external_tools: false,
            ..Default::default()
        },
    )
    .expect_err("excessive windowLog .tar.zst MUST fail closed without CLI fallback");
    assert!(
        matches!(err, ArchiveError::ArchiveBomb(_)),
        "expected ArchiveError::ArchiveBomb for .tar.zst windowLog=31, got: {err:?}"
    );
}

#[test]
fn split_archive_rejects_symlinks_truncation_and_supports_over_999_volumes() {
    let dir = tempdir().unwrap();

    // 1. Over-999 volume number regex support
    assert!(is_extractable_archive_name("huge.zip.1000"));
    let info1 = split_archive_info("huge.zip.1000").expect("1000 volume must parse");
    assert_eq!(info1.base_key, "huge.zip");
    assert_eq!(info1.volume_number, 1000);
    let info2 = split_archive_info("huge.7z.1234").expect("1234 volume must parse");
    assert_eq!(info2.base_key, "huge.7z");
    assert_eq!(info2.volume_number, 1234);

    // 2. MultiVolumeReader::read returns UnexpectedEof if a volume shrinks mid-read
    let v1 = dir.path().join("trunc.bin.001");
    let v2 = dir.path().join("trunc.bin.002");
    fs::write(&v1, b"ABCDEFGH").unwrap();
    fs::write(&v2, b"12345678").unwrap();
    let mut reader = MultiVolumeReader::open(vec![v1.clone(), v2]).unwrap();
    // Truncate v1 after open so actual file length < recorded volume length
    fs::write(&v1, b"AB").unwrap();
    let mut buf = [0u8; 8];
    let n1 = reader.read(&mut buf).unwrap();
    assert_eq!(&buf[..n1], b"AB");
    let err = reader.read(&mut buf).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

    // 3. Symlinked split volume rejected by MultiVolumeReader::open and join_byte_split_volumes
    #[cfg(unix)]
    {
        let secret = dir.path().join("secret.txt");
        fs::write(&secret, b"TOP_SECRET").unwrap();
        let p1 = dir.path().join("linkarc.zip.001");
        let p2 = dir.path().join("linkarc.zip.002");
        fs::write(&p1, b"PART1").unwrap();
        std::os::unix::fs::symlink(&secret, &p2).unwrap();

        let mv_err = MultiVolumeReader::open(vec![p1.clone(), p2.clone()])
            .err()
            .unwrap();
        assert_eq!(
            mv_err.kind(),
            io::ErrorKind::PermissionDenied,
            "MultiVolumeReader::open must reject symlinked split volumes"
        );
        assert!(
            matches!(
                join_byte_split_volumes(dir.path(), "linkarc.zip", &None),
                Err(ArchiveError::UnsafePath(_))
            ),
            "join_byte_split_volumes must reject symlinked split volumes"
        );
    }
}

#[test]
fn four_digit_split_archive_and_multipart_sibling_symlink_rejection() {
    let dir = tempdir().unwrap();

    // 1. 4-digit byte-split archive (.0001 / .0002) extracts cleanly via width-preserving helper
    let zip_bytes = {
        let mut cursor = io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            zw.start_file(
                "hello.txt",
                zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored),
            )
            .unwrap();
            zw.write_all(b"four-digit-split-ok").unwrap();
            zw.finish().unwrap();
        }
        cursor.into_inner()
    };
    let mid = zip_bytes.len() / 2;
    let p1 = dir.path().join("pack.zip.0001");
    let p2 = dir.path().join("pack.zip.0002");
    fs::write(&p1, &zip_bytes[..mid]).unwrap();
    fs::write(&p2, &zip_bytes[mid..]).unwrap();

    let out_dir = extract_archive(&p1, &ExtractOptions::default())
        .expect("4-digit .0001/.0002 split zip must extract cleanly")
        .expect("expected extraction output dir");
    assert_eq!(
        fs::read_to_string(out_dir.join("hello.txt")).unwrap(),
        "four-digit-split-ok"
    );

    // 2. Multi-part WinZip (.z01) and RAR (.part2.rar) sibling symlink rejection
    #[cfg(unix)]
    {
        let secret = dir.path().join("secret_target.bin");
        fs::write(&secret, b"DO_NOT_READ").unwrap();

        let z_main = dir.path().join("winzip_test.zip");
        fs::write(&z_main, &zip_bytes).unwrap();
        std::os::unix::fs::symlink(&secret, dir.path().join("winzip_test.z01")).unwrap();
        let err_z = extract_archive(&z_main, &ExtractOptions::default())
            .expect_err("symlinked .z01 sibling MUST be rejected");
        assert!(
            matches!(err_z, ArchiveError::UnsafePath(_)),
            "expected UnsafePath for symlinked .z01 sibling, got: {err_z:?}"
        );

        let r1 = dir.path().join("multi.part1.rar");
        fs::write(&r1, b"Rar!\x1a\x07\x01\x00").unwrap();
        std::os::unix::fs::symlink(&secret, dir.path().join("multi.part2.rar")).unwrap();
        let err_r = verify_multipart_siblings_no_symlinks(&r1)
            .expect_err("symlinked .part2.rar sibling MUST be rejected");
        assert!(
            matches!(err_r, ArchiveError::UnsafePath(_)),
            "expected UnsafePath for symlinked .part2.rar sibling, got: {err_r:?}"
        );
    }
}

#[test]
fn round3_archive_symlink_unsafe_path_volume_numbering_and_cli_wildcards() {
    let dir = tempdir().unwrap();

    // 1. Extended old-RAR (.s00) and WinZip (.z100) volume recognition + .000 non-primary skipping
    let s00 = split_archive_info("bundle.s00").expect(".s00 must be recognized as OldRar");
    assert_eq!(s00.kind, SplitArchiveKind::OldRar);
    assert_eq!(s00.volume_number, 102);
    let z100 = split_archive_info("bundle.z100").expect(".z100 must be recognized as WinZip");
    assert_eq!(z100.kind, SplitArchiveKind::WinZip);
    assert_eq!(z100.volume_number, 101);
    let zero_vol = dir.path().join("pack.zip.000");
    fs::write(&zero_vol, b"not-vol-1").unwrap();
    assert_eq!(
        extract_archive(&zero_vol, &ExtractOptions::default()).unwrap(),
        None,
        ".000 must be skipped as non-primary volume"
    );

    // 2. Wildcard rejection on 7z/unrar CLI wrappers
    let wild = dir.path().join("evil*.7z");
    assert!(matches!(
        run_7z_cli(
            Path::new("7z"),
            &wild,
            dir.path(),
            "",
            &None,
            ArchiveBudget::for_archive(1024)
        ),
        Err(ArchiveError::UnsafePath(_))
    ));
    assert!(matches!(
        run_unrar_cli(
            Path::new("unrar"),
            &wild,
            dir.path(),
            "",
            &None,
            ArchiveBudget::for_archive(1024)
        ),
        Err(ArchiveError::UnsafePath(_))
    ));

    // 3. Symlinked continuation volume maps to UnsafePath (never falls through to CLI) +
    //    detect_archive_file_encryption refuses symlinks
    #[cfg(unix)]
    {
        let secret = dir.path().join("secret.bin");
        fs::write(&secret, b"PK\x03\x04payload-bytes-for-test").unwrap();
        let sym_arc = dir.path().join("sym.zip");
        std::os::unix::fs::symlink(&secret, &sym_arc).unwrap();
        assert_eq!(
            detect_archive_file_encryption(&sym_arc),
            None,
            "detect_archive_file_encryption must refuse symlinks"
        );

        let v1 = dir.path().join("split_sym.zip.001");
        fs::write(&v1, b"PK\x03\x04partial").unwrap();
        std::os::unix::fs::symlink(&secret, dir.path().join("split_sym.zip.002")).unwrap();
        let err = extract_archive(&v1, &ExtractOptions::default())
            .expect_err("symlinked .002 continuation MUST return UnsafePath");
        assert!(
            matches!(err, ArchiveError::UnsafePath(_)),
            "expected ArchiveError::UnsafePath, got: {err:?}"
        );

        // Non-regular FIFO continuation volume MUST return UnsafePath (never fall through to 7z!)
        let fifo_v1 = dir.path().join("split_fifo.zip.001");
        fs::write(&fifo_v1, b"PK\x03\x04partial").unwrap();
        let fifo_v2 = dir.path().join("split_fifo.zip.002");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo_v2)
                .status()
                .expect("mkfifo")
                .success()
        );
        let err_fifo = extract_archive(&fifo_v1, &ExtractOptions::default())
            .expect_err("FIFO .002 continuation MUST return UnsafePath");
        assert!(
            matches!(err_fifo, ArchiveError::UnsafePath(_)),
            "expected ArchiveError::UnsafePath for FIFO continuation, got: {err_fifo:?}"
        );
    }

    // 4. WinZip `.z00` gets volume_number == 0 and skips cleanly without colliding with `.zip`
    let z00_info = split_archive_info("bundle.z00").expect(".z00 recognized as WinZip");
    assert_eq!(z00_info.kind, SplitArchiveKind::WinZip);
    assert_eq!(z00_info.volume_number, 0);
    let z00_file = dir.path().join("bundle.z00");
    fs::write(&z00_file, b"not-primary").unwrap();
    assert_eq!(
        extract_archive(&z00_file, &ExtractOptions::default()).unwrap(),
        None,
        ".z00 must be skipped as non-primary volume"
    );
}

#[test]
fn split_volume_gap_beyond_15_returns_explicit_missing_volume_error() {
    let dir = tempdir().unwrap();
    let v1 = dir.path().join("big.zip.001");
    let v18 = dir.path().join("big.zip.018");
    fs::write(&v1, b"PK\x03\x04dummy-part-1").unwrap();
    fs::write(&v18, b"dummy-part-18").unwrap();
    let err = extract_archive(&v1, &ExtractOptions::default())
        .expect_err("gap between .001 and .018 MUST fail with missing volume error");
    assert!(
        err.to_string().contains("Missing split archive volume"),
        "unexpected error: {err}"
    );
}
