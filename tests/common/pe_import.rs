pub fn imported_pe(libraries: &[(&str, &[&str])], wide: bool) -> Vec<u8> {
    let mut image = super::pe::benign_pe();
    let (directory, width) = if wide {
        image.copy_within(376..416, 392);
        image[376..392].fill(0);
        image[132..134].copy_from_slice(&0x8664u16.to_le_bytes());
        image[148..150].copy_from_slice(&240u16.to_le_bytes());
        let optional = &mut image[152..392];
        optional[..2].copy_from_slice(&0x020bu16.to_le_bytes());
        optional[24..32].copy_from_slice(&0x140000000u64.to_le_bytes());
        optional[72..112].fill(0);
        optional[108] = 16;
        (152 + 112 + 8, 8)
    } else {
        (152 + 96 + 8, 4)
    };
    let descriptor_bytes = (libraries.len() + 1) * 20;
    let rva = |offset: usize| 4096u32 + offset as u32;
    image[directory..directory + 4].copy_from_slice(&rva(0).to_le_bytes());
    image[directory + 4..directory + 8].copy_from_slice(&(descriptor_bytes as u32).to_le_bytes());
    let data = &mut image[512..];
    data.fill(0);
    let mut at = descriptor_bytes;
    for (index, &(library, names)) in libraries.iter().enumerate() {
        let original = at.next_multiple_of(width);
        let first = original + (names.len() + 1) * width;
        let dll = first + (names.len() + 1) * width;
        data[dll..dll + library.len()].copy_from_slice(library.as_bytes());
        at = dll + library.len() + 1;
        for (i, name) in names.iter().enumerate() {
            at = at.next_multiple_of(2);
            let address = u64::from(rva(at)).to_le_bytes();
            for table in [original, first] {
                let start = table + i * width;
                data[start..start + width].copy_from_slice(&address[..width]);
            }
            // The hint and string terminator remain zero in the read-only data section.
            let start = at + 2;
            data[start..start + name.len()].copy_from_slice(name.as_bytes());
            at = start + name.len() + 1;
        }
        let descriptor = index * 20;
        data[descriptor..descriptor + 4].copy_from_slice(&rva(original).to_le_bytes());
        data[descriptor + 12..descriptor + 16].copy_from_slice(&rva(dll).to_le_bytes());
        data[descriptor + 16..descriptor + 20].copy_from_slice(&rva(first).to_le_bytes());
    }
    image
}
