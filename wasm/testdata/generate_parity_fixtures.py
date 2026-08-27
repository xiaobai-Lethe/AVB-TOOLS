#!/usr/bin/env python3
"""
2026-08-28 06:40
用真实 avbtool.py 生成对拍基准数据，供 Rust 端逐字节比对
by white 2026

Usage (from the repository root):
    "avb签名工具/tools/python-3.8.0/python.exe" \
        AVB-TOOLS/wasm/testdata/generate_parity_fixtures.py \
        --avbtool "avb签名工具/tools/avbtool.py" \
        --keys AVB-TOOLS/keys \
        --out AVB-TOOLS/wasm/testdata

The golden files are intentionally small: the full signed partition is recorded as a
SHA-256 digest rather than committed verbatim, while the vbmeta struct and the 64-byte
footer are stored in full so a mismatch points straight at the offending field.
"""
import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile

IMAGE_SIZE = 40960
PARTITION_SIZE = 262144
SALT = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
HASHTREE_IMAGE_SIZE = 65536
HASHTREE_PARTITION_SIZE = 524288


def deterministic_image(size):
    """Byte i is i % 256, so the Rust test can rebuild the exact same input."""
    return bytes(bytearray(i % 256 for i in range(size)))


def run(python, avbtool, args, cwd):
    command = [python, avbtool] + args
    result = subprocess.run(command, cwd=cwd, capture_output=True)
    if result.returncode != 0:
        sys.stderr.write(" ".join(command) + "\n")
        sys.stderr.write(result.stderr.decode("utf-8", "replace") + "\n")
        raise SystemExit("avbtool failed")
    return result.stdout


def read_footer(data):
    footer = data[-64:]
    magic, major, minor, original_size, vbmeta_offset, vbmeta_size = struct.unpack(
        "!4s2LQQQ28x", footer
    )
    assert magic == b"AVBf", magic
    return footer, vbmeta_offset, vbmeta_size


def emit(out_dir, name, image):
    footer, vbmeta_offset, vbmeta_size = read_footer(image)
    with open(os.path.join(out_dir, name + ".vbmeta"), "wb") as handle:
        handle.write(image[vbmeta_offset:vbmeta_offset + vbmeta_size])
    with open(os.path.join(out_dir, name + ".footer"), "wb") as handle:
        handle.write(footer)
    with open(os.path.join(out_dir, name + ".sha256"), "w") as handle:
        handle.write(hashlib.sha256(image).hexdigest())
    print("{}: image={} bytes vbmeta={} bytes @ {}".format(
        name, len(image), vbmeta_size, vbmeta_offset))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--avbtool", required=True)
    parser.add_argument("--keys", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    python = sys.executable
    avbtool = os.path.abspath(args.avbtool)
    keys = os.path.abspath(args.keys)
    out_dir = os.path.abspath(args.out)
    os.makedirs(out_dir, exist_ok=True)

    work = tempfile.mkdtemp(prefix="avb-parity-")
    try:
        for bits in (2048, 4096):
            key = os.path.join(keys, "testkey_rsa{}.pem".format(bits))
            image_path = os.path.join(work, "boot.img")
            with open(image_path, "wb") as handle:
                handle.write(deterministic_image(IMAGE_SIZE))

            run(python, avbtool, [
                "add_hash_footer",
                "--image", image_path,
                "--partition_name", "boot",
                "--partition_size", str(PARTITION_SIZE),
                "--algorithm", "SHA256_RSA{}".format(bits),
                "--key", key,
                "--salt", SALT,
                "--rollback_index", "3",
                "--prop", "com.android.build.boot.os_version:14",
            ], work)

            with open(image_path, "rb") as handle:
                signed = handle.read()
            emit(out_dir, "hash_footer_rsa{}".format(bits), signed)

            # make_vbmeta_image inheriting the descriptors from the signed partition.
            vbmeta_path = os.path.join(work, "vbmeta.img")
            run(python, avbtool, [
                "make_vbmeta_image",
                "--output", vbmeta_path,
                "--algorithm", "SHA256_RSA{}".format(bits),
                "--key", key,
                "--rollback_index", "5",
                "--flags", "0",
                "--rollback_index_location", "0",
                "--padding_size", "4096",
                "--include_descriptors_from_image", image_path,
            ], work)
            with open(vbmeta_path, "rb") as handle:
                vbmeta = handle.read()
            with open(os.path.join(out_dir, "vbmeta_rsa{}.img".format(bits)), "wb") as handle:
                handle.write(vbmeta)
            print("vbmeta_rsa{}: {} bytes".format(bits, len(vbmeta)))

        # A hashtree partition, without FEC (upstream needs the external `fec` binary).
        tree_path = os.path.join(work, "system.img")
        with open(tree_path, "wb") as handle:
            handle.write(deterministic_image(HASHTREE_IMAGE_SIZE))
        run(python, avbtool, [
            "add_hashtree_footer",
            "--image", tree_path,
            "--partition_name", "system",
            "--partition_size", str(HASHTREE_PARTITION_SIZE),
            "--algorithm", "SHA256_RSA2048",
            "--key", os.path.join(keys, "testkey_rsa2048.pem"),
            "--salt", SALT,
            "--hash_algorithm", "sha256",
            "--do_not_generate_fec",
        ], work)
        with open(tree_path, "rb") as handle:
            emit(out_dir, "hashtree_rsa2048", handle.read())

        # extract_public_key for both keys.
        for bits in (2048, 4096):
            pub_path = os.path.join(work, "pub{}.bin".format(bits))
            run(python, avbtool, [
                "extract_public_key",
                "--key", os.path.join(keys, "testkey_rsa{}.pem".format(bits)),
                "--output", pub_path,
            ], work)
            shutil.copy(pub_path, os.path.join(out_dir, "pubkey_rsa{}.bin".format(bits)))
            print("pubkey_rsa{}: ok".format(bits))
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
