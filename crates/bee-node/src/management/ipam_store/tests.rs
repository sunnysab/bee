use super::*;

const CONTEXT: Context = Context {
    network: [7; 32],
    owner: [3; 32],
    root: [5; 32],
    epoch: 1,
    realm: [2; 16],
};

struct Temp(std::path::PathBuf);
impl Temp {
    fn new() -> Self {
        let id = u64::from_be_bytes(bee_core::random().unwrap());
        let path = std::env::temp_dir().join(format!("bee-ipam-{}-{id:x}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> std::path::PathBuf {
        self.0.join("management.ipam")
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn open(temp: &Temp, context: Context, initialize: bool, image: &[u8]) -> Result<Store> {
    Store::open(&temp.path(), context, initialize, image)
}

/// Recomputes a slot digest so a test can present structurally valid damage.
fn reseal(bytes: &mut [u8], prefix: &[u8; PREFIX], slot: usize) {
    let start = PREFIX + slot * SLOT;
    let generation = u64::from_be_bytes(bytes[start..start + 8].try_into().unwrap());
    let length = u32::from_be_bytes(bytes[start + 8..start + 12].try_into().unwrap()) as usize;
    let hash = checksum(
        prefix,
        generation,
        &bytes[start + HEADER..start + HEADER + length],
    );
    bytes[start + 12..start + HEADER].copy_from_slice(&hash);
}

#[test]
fn seeded_image_commits_into_the_older_slot_and_reopens() {
    let temp = Temp::new();
    let initial = vec![9u8; 96];
    let next = vec![4u8; 128];
    let store = open(&temp, CONTEXT, true, &initial).unwrap();
    assert!(store.ensure_healthy().is_ok());
    assert_eq!(store.generation(), 2);
    assert_eq!(
        store.images(),
        vec![(1, initial.clone()), (2, initial.clone())]
    );
    let mut file = File::open(temp.path()).unwrap();
    let mut buffer = vec![0; SLOT];
    for (index, expected_generation) in [(0, 1), (1, 2)] {
        let (generation, image) = read_slot(&mut file, &store.prefix, index, &mut buffer).unwrap();
        assert_eq!(generation, expected_generation);
        assert_eq!(image, initial);
    }
    drop(file);
    drop(store);

    // Recover the fresh pair before any commit can replace either seed slot.
    let mut store = open(&temp, CONTEXT, false, &[]).unwrap();
    assert_eq!(store.generation(), 2);
    assert_eq!(
        store.images(),
        vec![(1, initial.clone()), (2, initial.clone())]
    );
    store.commit(&next).unwrap();
    assert_eq!(store.generation(), 3);
    assert_eq!(
        store.images(),
        vec![(2, initial.clone()), (3, next.clone())]
    );
    drop(store);

    let metadata = std::fs::metadata(temp.path()).unwrap();
    assert_eq!(metadata.len(), LENGTH as u64);
    assert_eq!(metadata.permissions().mode() & 0o077, 0);

    let store = open(&temp, CONTEXT, false, &[]).unwrap();
    assert_eq!(store.generation(), 3);
    assert_eq!(store.images(), vec![(2, initial), (3, next)]);
}

#[test]
fn missing_lock_context_and_permission_policy() {
    let temp = Temp::new();
    let image = vec![1u8; 64];
    assert!(matches!(
        open(&temp, CONTEXT, false, &[]),
        Err(Error::Invalid("IPAM_STATE_REQUIRED"))
    ));
    for context in [
        Context {
            network: [0; 32],
            ..CONTEXT
        },
        Context {
            owner: [0; 32],
            ..CONTEXT
        },
        Context {
            root: [0; 32],
            ..CONTEXT
        },
        Context {
            epoch: 0,
            ..CONTEXT
        },
    ] {
        assert!(matches!(
            Store::open(&temp.path(), context, true, &image),
            Err(Error::Invalid("BAD_IPAM_CONTEXT"))
        ));
    }
    // An oversized seed is rejected before the file (or any byte) exists.
    let oversize = vec![1u8; MAX_IMAGE + 1];
    assert!(matches!(
        open(&temp, CONTEXT, true, &oversize),
        Err(Error::Invalid("IPAM_IMAGE_TOO_LARGE"))
    ));
    assert!(!temp.path().exists());

    let store = open(&temp, CONTEXT, true, &image).unwrap();
    assert!(matches!(
        open(&temp, CONTEXT, true, &image),
        Err(Error::Invalid("IPAM_EXISTS"))
    ));
    assert!(matches!(
        open(&temp, CONTEXT, false, &[]),
        Err(Error::Invalid("IPAM_LOCKED"))
    ));
    drop(store);

    for context in [
        Context {
            network: [8; 32],
            ..CONTEXT
        },
        Context {
            owner: [8; 32],
            ..CONTEXT
        },
        Context {
            root: [8; 32],
            ..CONTEXT
        },
        Context {
            epoch: CONTEXT.epoch + 1,
            ..CONTEXT
        },
        Context {
            realm: [8; 16],
            ..CONTEXT
        },
    ] {
        assert!(matches!(
            Store::open(&temp.path(), context, false, &[]),
            Err(Error::Invalid("IPAM_CONTEXT"))
        ));
    }

    let link = temp.0.join("link");
    std::os::unix::fs::symlink(temp.path(), &link).unwrap();
    assert!(Store::open(&link, CONTEXT, false, &[]).is_err());
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        open(&temp, CONTEXT, false, &[]),
        Err(Error::Invalid("UNSAFE_IPAM"))
    ));
}

#[test]
fn either_slot_damage_or_wrong_length_is_fatal() {
    let temp = Temp::new();
    let image = vec![5u8; 256];
    drop(open(&temp, CONTEXT, true, &image).unwrap());
    let original = std::fs::read(temp.path()).unwrap();
    assert_eq!(original.len(), LENGTH);
    // The intact older slot never rescues a damaged newer body or digest.
    for index in [PREFIX, PREFIX + SLOT + HEADER + 8, LENGTH - 1] {
        let mut bad = original.clone();
        bad[index] ^= 1;
        std::fs::write(temp.path(), bad).unwrap();
        assert!(
            open(&temp, CONTEXT, false, &[]).is_err(),
            "damage at {index} must not fall back to a slot"
        );
    }
    for length in [0, LENGTH - 1, LENGTH + 1] {
        let mut bad = original.clone();
        bad.resize(length, 0);
        std::fs::write(temp.path(), bad).unwrap();
        assert!(
            open(&temp, CONTEXT, false, &[]).is_err(),
            "file length {length} must be rejected"
        );
    }
}

#[test]
fn resealed_padding_generation_gap_and_bad_length_are_still_rejected() {
    let temp = Temp::new();
    let image = vec![5u8; 64];
    let store = open(&temp, CONTEXT, true, &image).unwrap();
    let prefix = store.prefix;
    drop(store);
    let original = std::fs::read(temp.path()).unwrap();

    // Resealed non-zero padding is corruption, not spare space.
    let start = PREFIX + SLOT;
    let mut bad = original.clone();
    bad[start + HEADER + image.len()] = 1;
    reseal(&mut bad, &prefix, 1);
    std::fs::write(temp.path(), bad).unwrap();
    assert!(matches!(
        open(&temp, CONTEXT, false, &[]),
        Err(Error::Invalid("IPAM_CORRUPT"))
    ));

    // A resealed newer slot must still sit exactly one generation above the older one.
    let mut bad = original.clone();
    let gap = encode_slot(&prefix, 4, &image).unwrap();
    bad[PREFIX + SLOT..PREFIX + 2 * SLOT].copy_from_slice(&gap);
    std::fs::write(temp.path(), bad).unwrap();
    assert!(matches!(
        open(&temp, CONTEXT, false, &[]),
        Err(Error::Invalid("IPAM_CORRUPT"))
    ));

    // An empty or impossible length is rejected before any body slice is trusted.
    for length in [0u32, SLOT as u32] {
        let mut bad = original.clone();
        bad[start + 8..start + 12].copy_from_slice(&length.to_be_bytes());
        std::fs::write(temp.path(), bad).unwrap();
        assert!(open(&temp, CONTEXT, false, &[]).is_err(), "length {length}");
    }
}

#[test]
fn validation_errors_change_nothing_but_the_capacity_holds() {
    let temp = Temp::new();
    let seed = vec![1u8; 64];
    let mut store = open(&temp, CONTEXT, true, &seed).unwrap();
    let before = std::fs::read(temp.path()).unwrap();
    let generation = store.generation();
    assert!(matches!(
        store.commit(&[]),
        Err(Error::Invalid("IPAM_IMAGE_EMPTY"))
    ));
    let oversize = vec![1u8; MAX_IMAGE + 1];
    assert!(matches!(
        store.commit(&oversize),
        Err(Error::Invalid("IPAM_IMAGE_TOO_LARGE"))
    ));
    assert!(store.ensure_healthy().is_ok());
    assert_eq!(store.generation(), generation);
    assert_eq!(std::fs::read(temp.path()).unwrap(), before);

    let full = vec![3u8; MAX_IMAGE];
    store.commit(&full).unwrap();
    assert_eq!(store.generation(), 3);
    drop(store);
    let store = open(&temp, CONTEXT, false, &[]).unwrap();
    assert_eq!(store.generation(), 3);
    assert_eq!(store.images()[1].1, full);
}

#[test]
fn write_failure_poisons_and_keeps_the_published_slots() {
    let temp = Temp::new();
    let seed = vec![1u8; 64];
    let mut store = open(&temp, CONTEXT, true, &seed).unwrap();
    let second = vec![2u8; 64];
    store.commit(&second).unwrap();
    let images = store.images();
    let generation = store.generation();
    // Replace only this owned test descriptor with a read-only one: write_all fails.
    store.file = File::open(temp.path()).unwrap();
    let third = vec![3u8; 64];
    assert!(store.commit(&third).is_err());
    assert!(matches!(
        store.ensure_healthy(),
        Err(Error::Invalid("IPAM_POISONED"))
    ));
    assert_eq!(store.generation(), generation);
    assert_eq!(store.images(), images);
    let fourth = vec![4u8; 64];
    assert!(matches!(
        store.commit(&fourth),
        Err(Error::Invalid("IPAM_POISONED"))
    ));
    drop(store);

    let store = open(&temp, CONTEXT, false, &[]).unwrap();
    assert_eq!(store.generation(), generation);
    assert_eq!(store.images(), images);
}

#[test]
fn generation_exhaustion_poisons_without_writing() {
    let temp = Temp::new();
    let seed = vec![1u8; 64];
    let mut store = open(&temp, CONTEXT, true, &seed).unwrap();
    let before = std::fs::read(temp.path()).unwrap();
    store.generation = u64::MAX;
    let next = vec![2u8; 64];
    assert!(matches!(
        store.commit(&next),
        Err(Error::Invalid("IPAM_GENERATION_EXHAUSTED"))
    ));
    assert!(matches!(
        store.ensure_healthy(),
        Err(Error::Invalid("IPAM_POISONED"))
    ));
    assert_eq!(std::fs::read(temp.path()).unwrap(), before);
    drop(store);

    let store = open(&temp, CONTEXT, false, &[]).unwrap();
    assert_eq!(store.generation(), 2);
    assert_eq!(store.images()[1].1, seed);
}
