/**
 * 2026-08-28 06:05
 * 实现 dm-verity Merkle 哈希树的层偏移计算与生成
 * by white 2026
 */
use crate::algorithm::{HashKind, digest};
use crate::util::round_to_multiple;

/// Rounds up to the next power of two, matching avbtool's `round_to_pow2`.
pub fn round_to_pow2(value: u64) -> u64 {
    if value <= 1 {
        return 1;
    }
    1u64 << (64 - (value - 1).leading_zeros())
}

/// Each digest inside the tree is padded out to a power-of-two stride, so a 20-byte
/// SHA-1 digest occupies 32 bytes.
pub fn digest_padding(digest_size: u64) -> u64 {
    round_to_pow2(digest_size) - digest_size
}

/// Hash levels are stored upside down, so their offsets must be known up front.
pub fn calc_hash_level_offsets(
    image_size: u64,
    block_size: u64,
    digest_size: u64,
) -> (Vec<u64>, u64) {
    let mut level_sizes: Vec<u64> = Vec::new();
    let mut tree_size = 0u64;
    let mut size = image_size;

    while size > block_size {
        let num_blocks = size.div_ceil(block_size);
        let level_size = round_to_multiple(num_blocks * digest_size, block_size);
        level_sizes.push(level_size);
        tree_size += level_size;
        size = level_size;
    }

    let num_levels = level_sizes.len();
    let mut level_offsets = Vec::with_capacity(num_levels);
    for n in 0..num_levels {
        level_offsets.push(level_sizes[n + 1..].iter().sum());
    }

    (level_offsets, tree_size)
}

/// Builds the Merkle tree over `image`, returning the root digest and the tree bytes.
pub fn generate_hash_tree(
    image: &[u8],
    image_size: u64,
    block_size: u64,
    hash: HashKind,
    salt: &[u8],
    padding_per_digest: u64,
    level_offsets: &[u64],
    tree_size: u64,
) -> (Vec<u8>, Vec<u8>) {
    let mut tree = vec![0u8; tree_size as usize];

    if image_size == block_size {
        let root = digest(hash, &[salt, &image[..block_size as usize]]);
        return (root, tree);
    }

    let block = block_size as usize;
    let mut hash_src_size = image_size;
    let mut level_num = 0usize;
    let mut level_output: Vec<u8> = Vec::new();

    while hash_src_size > block_size {
        level_output = Vec::with_capacity(hash_src_size.div_ceil(block_size) as usize * block);
        let mut remaining = hash_src_size;

        while remaining > 0 {
            let consumed = remaining.min(block_size) as usize;
            let start = (hash_src_size - remaining) as usize;

            let chunk: &[u8] = if level_num == 0 {
                &image[start..start + consumed]
            } else {
                let offset = level_offsets[level_num - 1] as usize + start;
                &tree[offset..offset + consumed]
            };

            // Short trailing blocks are hashed as if zero-filled to the block size.
            let tail = vec![0u8; block - consumed];
            let block_digest = digest(hash, &[salt, chunk, &tail]);

            level_output.extend_from_slice(&block_digest);
            level_output.extend(std::iter::repeat_n(0u8, padding_per_digest as usize));
            remaining -= consumed as u64;
        }

        let padded_len = round_to_multiple(level_output.len() as u64, block_size) as usize;
        level_output.resize(padded_len, 0);

        let offset = level_offsets[level_num] as usize;
        tree[offset..offset + level_output.len()].copy_from_slice(&level_output);

        hash_src_size = level_output.len() as u64;
        level_num += 1;
    }

    let root = digest(hash, &[salt, &level_output]);
    (root, tree)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_to_pow2_matches_python() {
        assert_eq!(round_to_pow2(32), 32);
        assert_eq!(round_to_pow2(20), 32);
        assert_eq!(round_to_pow2(64), 64);
        assert_eq!(round_to_pow2(1), 1);
        assert_eq!(digest_padding(32), 0);
        assert_eq!(digest_padding(20), 12);
    }

    #[test]
    fn level_offsets_for_a_two_level_tree() {
        // 1 MiB of data with 4 KiB blocks and 32-byte digests needs two levels:
        // level 0 holds 256 digests (8192 bytes -> 8192), level 1 holds 2 digests (4096).
        let (offsets, tree_size) = calc_hash_level_offsets(1024 * 1024, 4096, 32);
        assert_eq!(tree_size, 8192 + 4096);
        assert_eq!(offsets, vec![4096, 0]);
    }

    #[test]
    fn single_block_image_returns_root_only() {
        let image = vec![0xa5u8; 4096];
        let (offsets, tree_size) = calc_hash_level_offsets(4096, 4096, 32);
        assert_eq!(tree_size, 0);
        assert!(offsets.is_empty());

        let (root, tree) = generate_hash_tree(
            &image,
            4096,
            4096,
            HashKind::Sha256,
            b"\x01\x02",
            0,
            &offsets,
            tree_size,
        );
        assert!(tree.is_empty());
        assert_eq!(root, digest(HashKind::Sha256, &[b"\x01\x02", &image]));
    }

    #[test]
    fn two_block_image_hashes_each_block_then_the_level() {
        let mut image = vec![0x11u8; 4096];
        image.extend(std::iter::repeat_n(0x22u8, 4096));
        let (offsets, tree_size) = calc_hash_level_offsets(8192, 4096, 32);
        assert_eq!(tree_size, 4096);

        let salt = b"salt";
        let (root, tree) = generate_hash_tree(
            &image,
            8192,
            4096,
            HashKind::Sha256,
            salt,
            0,
            &offsets,
            tree_size,
        );

        let first = digest(HashKind::Sha256, &[salt, &image[0..4096]]);
        let second = digest(HashKind::Sha256, &[salt, &image[4096..8192]]);
        assert_eq!(&tree[0..32], first.as_slice());
        assert_eq!(&tree[32..64], second.as_slice());
        assert!(tree[64..].iter().all(|byte| *byte == 0));

        let mut level = first.clone();
        level.extend_from_slice(&second);
        level.resize(4096, 0);
        assert_eq!(root, digest(HashKind::Sha256, &[salt, &level]));
    }
}
