use super::*;

#[test]
fn typed_helper_pointer_targets_are_supported_scalars_or_records() {
    let types = [
        Type::Struct {
            packed: false,
            fields: vec![16, 32],
        },
        Type::Struct {
            packed: true,
            fields: vec![69, 64],
        },
        Type::Pointer(70),
        Type::Pointer(65),
        Type::Array {
            len: 3,
            element: 16,
        },
        Type::Pointer(73),
        Type::Struct {
            packed: false,
            fields: vec![65],
        },
        Type::Pointer(75),
        Type::Pointer(16),
    ];
    for ty in [65, 66, 67, 68, 71, 77] {
        assert!(helper_pointer_supported(&types, ty));
    }
    for ty in [1, 69, 72, 74, 76] {
        assert!(!helper_pointer_supported(&types, ty));
    }
}

#[test]
fn scalar_arrays_use_stock_stride_alignment_and_live_storage() -> io::Result<()> {
    for (width, pointer_ty) in [(16, 66), (32, 67), (64, 68)] {
        let stride = width as usize / 8;
        let types = [Type::Array {
            len: 3,
            element: width,
        }];
        let array = Slot::new(69, true, 9, &types)?;
        let start = 9usize.next_multiple_of(stride);
        assert_eq!(array.object(), start..start + 3 * stride);
        let pointer = Slot::new(pointer_ty, false, array.end(), &types)?;
        let displacement = Slot::new(32, false, pointer.end(), &types)?;
        let slots = [array, pointer, displacement];
        let mut frame = Frame::new(&slots);
        frame.set(2, (2 * stride) as u64);
        let element = MemoryOp::ArrayElement {
            base: Address::Object(0),
            byte_offset: Value::Local(2),
            array_size: 3 * stride,
            stride,
        }
        .eval(&mut frame, &[])
        .unwrap();
        frame.set(1, element);
        Address::Pointer(1)
            .write(&mut frame, &vec![b'L'; stride])
            .unwrap();
        let bytes = Address::Object(0).read(&frame, 3 * stride).unwrap();
        assert!(bytes[..2 * stride].iter().all(|&b| b == 0));
        assert!(bytes[2 * stride..].iter().all(|&b| b == b'L'));
        frame.enter(&[], &[])?;
        frame.leave()?;
        assert_eq!(
            Address::Pointer(1).read(&frame, stride),
            Ok(vec![b'L'; stride].as_slice())
        );
    }
    Ok(())
}

#[test]
fn scalar_array_elements_require_aligned_complete_live_spans() -> io::Result<()> {
    let types = [Type::Array {
        len: 3,
        element: 16,
    }];
    let slots = [Slot::new(69, true, 0, &types)?];
    let mut frame = Frame::new(&slots);
    let element = |byte_offset, array_size| MemoryOp::ArrayElement {
        base: Address::Object(0),
        byte_offset: Value::Constant(byte_offset),
        array_size,
        stride: 2,
    };
    assert!(element(4, 6).eval(&mut frame, &[]).is_ok());
    assert_eq!(
        element(1, 6).eval(&mut frame, &[]),
        Err(MemoryFault::Bounds)
    );
    assert_eq!(
        element(6, 6).eval(&mut frame, &[]),
        Err(MemoryFault::Bounds)
    );
    assert_eq!(
        element(0, 8).eval(&mut frame, &[]),
        Err(MemoryFault::Bounds)
    );

    for (len, width) in [(0, 16), (usize::MAX, 64), (1, 65)] {
        assert_eq!(
            scalar_array_layout(len, width).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
    Ok(())
}

#[test]
fn flat_scalar_records_use_stock_frame_layout() -> io::Result<()> {
    for packed in [false, true] {
        let types = [Type::Struct {
            packed,
            fields: vec![8, 16, 32, 64],
        }];
        let word = Slot::new(32, false, 0, &types)?;
        let record = Slot::new(69, true, word.end(), &types)?;
        let pointer = Slot::new(65, false, record.end(), &types)?;
        assert_eq!(record.object(), 8..23);
        assert_eq!(pointer.object(), 24..32);
        assert_eq!(scalar_record_size(&[8, 16, 32, 64], &types)?, 15);
    }
    Ok(())
}

#[test]
fn nested_scalar_records_use_recursive_layout() -> io::Result<()> {
    for packed in [false, true] {
        let types = [
            Type::Struct {
                packed,
                fields: vec![64, 16],
            },
            Type::Struct {
                packed: !packed,
                fields: vec![16, 69, 8],
            },
            Type::Struct {
                packed,
                fields: vec![8, 70, 32],
            },
            Type::Pointer(70),
            Type::Pointer(69),
        ];
        let record = Slot::new(71, true, 4, &types)?;
        assert_eq!(record.object(), 8..26);
        let slots = [
            record,
            Slot::new(72, false, record.end(), &types)?,
            Slot::new(73, false, 40, &types)?,
            Slot::new(68, false, 48, &types)?,
        ];
        let mut frame = Frame::new(&slots);
        let inner = MemoryOp::RecordField {
            base: Address::Object(0),
            offset: 1,
            record_size: 18,
        }
        .eval(&mut frame, &[])
        .unwrap();
        frame.set(1, inner);
        let leaf = MemoryOp::RecordField {
            base: Address::Pointer(1),
            offset: 2,
            record_size: 13,
        }
        .eval(&mut frame, &[])
        .unwrap();
        frame.set(2, leaf);
        let word = MemoryOp::RecordField {
            base: Address::Pointer(2),
            offset: 0,
            record_size: 10,
        }
        .eval(&mut frame, &[])
        .unwrap();
        frame.set(3, word);
        Address::Pointer(3)
            .write(&mut frame, &123456789u64.to_ne_bytes())
            .unwrap();
        assert_eq!(
            Address::Object(0).read(&frame, 11).unwrap()[3..11],
            123456789u64.to_ne_bytes()
        );
        // Record-field formation retains the same registration across a helper return.
        frame.enter(&[], &[])?;
        frame.leave()?;
        assert_eq!(
            Address::Pointer(3).read(&frame, 8),
            Ok(123456789u64.to_ne_bytes().as_slice())
        );
    }
    Ok(())
}

#[test]
fn record_field_requires_complete_parent_span() -> io::Result<()> {
    let types = [Type::Struct {
        packed: false,
        fields: vec![8, 16],
    }];
    let slots = [Slot::new(69, true, 0, &types)?];
    let mut frame = Frame::new(&slots);
    let field = |record_size| MemoryOp::RecordField {
        base: Address::Object(0),
        offset: 0,
        record_size,
    };
    assert!(field(3).eval(&mut frame, &[]).is_ok());
    assert_eq!(field(4).eval(&mut frame, &[]), Err(MemoryFault::Bounds));
    Ok(())
}

#[test]
fn scalar_record_layout_rejects_unsupported_field_trees() -> io::Result<()> {
    let structs = |fields| Type::Struct {
        packed: false,
        fields,
    };
    let types = [
        structs(vec![8; 32]),
        structs(vec![69, 69]),
        structs(vec![65]),
        structs(vec![72]),
    ];
    assert_eq!(scalar_record_size(&[69], &types)?, 32);
    for fields in [&[70][..], &[71], &[72]] {
        assert_eq!(
            scalar_record_size(fields, &types).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
    let deep = (0..SCALAR_RECORD_DEPTH_LIMIT)
        .map(|i| structs(vec![if i == 0 { 8 } else { 68 + i as u64 }]))
        .collect::<Vec<_>>();
    assert_eq!(
        scalar_record_size(&[69 + (SCALAR_RECORD_DEPTH_LIMIT - 2) as u64], &deep)?,
        1
    );
    assert_eq!(
        scalar_record_size(&[69 + (SCALAR_RECORD_DEPTH_LIMIT - 1) as u64], &deep)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    Ok(())
}

#[test]
fn resumed_frame_preserves_live_pointer_registration() -> io::Result<()> {
    let types = [Type::Bytes(4)];
    let slots = [
        Slot::new(32, false, 0, &types)?,
        Slot::new(69, true, 4, &types)?,
        Slot::new(65, false, 8, &types)?,
    ];
    let mut frame = Frame::new(&slots);
    let pointer = MemoryOp::Gep(Address::Object(1), Value::Constant(1), 1)
        .eval(&mut frame, &[])
        .unwrap();
    frame.set(2, pointer);
    assert_eq!(frame.pointer_integer(2)?, 0xffff_ffff_0000_0005);
    frame.enter(&[], &[])?;
    frame.leave()?;
    assert_eq!(frame.pointer_integer(2)?, 0xffff_ffff_0000_0005);
    Address::Object(1).write(&mut frame, b"pens").unwrap();
    assert_eq!(Address::Pointer(2).read(&frame, 3), Ok(b"ens".as_slice()));
    let transfer = |overlapping| MemoryOp::Transfer {
        dest: Address::Pointer(2),
        source: Address::Object(1),
        len: Value::Constant(2),
        overlapping,
    };
    assert_eq!(
        transfer(false).eval(&mut frame, &[]),
        Err(MemoryFault::OverlappingCopy)
    );
    assert_eq!(transfer(true).eval(&mut frame, &[]), Ok(0));
    assert_eq!(Address::Object(1).read(&frame, 4), Ok(b"ppes".as_slice()));
    let fresh = MemoryOp::Gep(Address::Object(1), Value::Constant(1), 1)
        .eval(&mut frame, &[])
        .unwrap();
    assert_ne!(pointer, fresh);
    assert!(frame.same_object((pointer >> 32) as u32, (fresh >> 32) as u32));
    frame.set(2, fresh);
    assert_eq!(frame.pointer_integer(2)?, 0xffff_fffd_0000_0005);
    Ok(())
}

#[test]
fn live_frame_registration_budget_is_bounded() -> io::Result<()> {
    let slots = [Slot::new(8, true, 0, &[])?];
    let mut frame = Frame::new(&slots);
    let pointer = MemoryOp::Gep(Address::Object(0), Value::Constant(0), 1);
    for _ in 0..LIVE_FRAME_ALIAS_LIMIT {
        pointer.eval(&mut frame, &[]).unwrap();
        frame.enter(&[], &[])?;
        frame.leave()?;
    }
    assert_eq!(frame.current.prior.len(), LIVE_FRAME_ALIAS_LIMIT);
    pointer.eval(&mut frame, &[]).unwrap();
    frame.enter(&[], &[])?;
    assert_eq!(
        frame.leave().unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    // Direct accesses do not form persistent pointers or consume aliases.
    let mut direct = Frame::new(&slots);
    for _ in 0..=LIVE_FRAME_ALIAS_LIMIT {
        Address::Object(0).write(&mut direct, b"L").unwrap();
        direct.enter(&[], &[])?;
        direct.leave()?;
    }
    assert!(direct.current.prior.is_empty());
    assert_eq!(direct.next_object, slots.len() as u32 + 1);
    assert_eq!(Address::Object(0).read(&direct, 1), Ok(b"L".as_slice()));

    let mut scalar = Frame::new(&[]);
    for _ in 0..=LIVE_FRAME_ALIAS_LIMIT {
        scalar.enter(&[], &[])?;
        scalar.leave()?;
    }
    assert!(scalar.current.prior.is_empty());
    Ok(())
}

#[test]
fn pointer_cells_preserve_immutable_array_bounds() -> io::Result<()> {
    let slots = [
        Slot::new(8, false, 0, &[])?,
        Slot::new(65, true, 1, &[])?,
        Slot::new(65, false, 16, &[])?,
    ];
    assert_eq!(slots[1].object(), 8..16);
    // A pointer cell can only be read or written through typed COPY.
    assert!(Address::decode(&mut Cursor(b"aa"), &slots, &[], true).is_err());
    assert!(Address::decode(&mut Cursor(b"aa"), &slots, &[], false).is_err());
    let globals = [
        Global::Bytes(Arc::from(*b"pen"), 32),
        Global::Bytes(Arc::from(*b"pad"), 35),
    ];
    let mut frame = Frame::new(&slots);
    frame.module_globals = &globals;
    frame.set(2, module_pointer(0, 2)?);
    let address = Address::Pointer(2);
    assert_eq!(address.read(&frame, 1), Ok(b"n".as_slice()));
    assert_eq!(address.read(&frame, 2), Err(MemoryFault::Bounds));
    assert_eq!(address.write(&mut frame, b"x"), Err(MemoryFault::Immutable));
    assert_eq!(frame.pointer_integer(2)?, (7 << 32) | 34);
    let past_end = MemoryOp::Gep(address, Value::Constant(2), 1);
    assert_eq!(past_end.eval(&mut frame, &[]), Err(MemoryFault::Bounds));
    Ok(())
}

#[test]
fn environment_bytes_stay_guarded_across_calls_and_transfers() -> io::Result<()> {
    let types = [Type::Bytes(8)];
    let caller = [
        Slot::new(69, true, 0, &types)?,
        Slot::new(65, false, 8, &types)?,
    ];
    let child = [Slot::new(65, false, 0, &[])?];
    let mut frame = Frame::new(&caller);
    let pointer = MemoryOp::Gep(Address::Object(0), Value::Constant(1), 1)
        .eval(&mut frame, &[])
        .unwrap();
    frame.set(1, pointer);
    frame.enter(&child, &[Value::Local(1)])?;
    Address::Pointer(0).mark_environment(&mut frame, 5).unwrap();
    assert_eq!(
        Address::Pointer(0).read(&frame, 1),
        Err(MemoryFault::Environment)
    );
    Address::Pointer(0).write_at(&mut frame, 1, b"A").unwrap();
    frame.leave()?;
    let id = frame.current.registration.base;
    assert_eq!(Address::Object(0).remaining(&frame), Ok(&[0][..]));
    assert_eq!(frame.read(id, 0..1), Ok(&[0][..]));
    assert_eq!(frame.read(id, 6..8), Ok(&[0; 2][..]));
    assert_eq!(
        frame.transfer(id, 1..2, id, 2..3),
        Err(MemoryFault::Environment)
    );
    assert_eq!(frame.read(id, 2..3), Ok(b"A".as_slice()));
    frame.transfer(id, 2..3, id, 4..5).unwrap();
    assert_eq!(frame.read(id, 4..5), Ok(b"A".as_slice()));
    assert_eq!(frame.read(id, 3..5), Err(MemoryFault::Environment));
    Ok(())
}

#[test]
fn read_and_seek_share_a_cursor_and_preserve_other_bytes() -> io::Result<()> {
    let slots = [Slot::new(32, true, 0, &[])?, Slot::new(32, false, 4, &[])?];
    let mut frame = Frame::new(&slots);
    frame.set(0, u32::MAX.into());
    frame.set(1, 123);
    let input = b"abc";
    let seek = |pos: i32, whence| {
        MemoryOp::Seek(Value::Constant(pos as u32 as u64), Value::Constant(whence))
    };
    assert_eq!(seek(-2, 2).eval(&mut frame, input), Ok(1));
    assert_eq!(seek(-2, 1).eval(&mut frame, input), Ok(u32::MAX.into()));
    let read = MemoryOp::Read(Address::Object(0), Value::Constant(3));
    assert_eq!(read.eval(&mut frame, input), Ok(2));
    assert_eq!(&frame.current.bytes[..4], &[b'b', b'c', 255, 255]);
    assert_eq!(
        frame.get(0),
        u64::from(u32::from_ne_bytes([b'b', b'c', 255, 255]))
    );
    assert_eq!(read.eval(&mut frame, input), Ok(0));
    assert_eq!(frame.cursor, 3);
    assert_eq!(frame.get(1), 123);
    Ok(())
}

#[test]
fn moves_only_verified_ranges_and_compares_unsigned_bytes() -> io::Result<()> {
    let types = [Type::Bytes(4)];
    let slots = [
        Slot::new(69, true, 0, &types)?,
        Slot::new(65, false, 4, &types)?,
    ];
    let mut frame = Frame::new(&slots);
    let set = MemoryOp::Fill(
        Address::Object(0),
        Value::Constant(0xff),
        Value::Constant(4),
    );
    assert_eq!(set.eval(&mut frame, &[]), Ok(0));
    let source = Address::Constant(b"abc".as_slice().into(), 0);
    let copy = MemoryOp::Transfer {
        dest: Address::Object(0),
        source,
        len: Value::Constant(3),
        overlapping: false,
    };
    assert_eq!(copy.eval(&mut frame, &[]), Ok(0));
    let gep = MemoryOp::Gep(Address::Object(0), Value::Constant(1), 1);
    let ptr = gep.eval(&mut frame, &[]).unwrap();
    frame.set(1, ptr);
    let transfer = |overlapping| MemoryOp::Transfer {
        dest: Address::Pointer(1),
        source: Address::Object(0),
        len: Value::Constant(2),
        overlapping,
    };
    assert_eq!(
        transfer(false).eval(&mut frame, &[]),
        Err(MemoryFault::OverlappingCopy)
    );
    assert_eq!(transfer(true).eval(&mut frame, &[]), Ok(0));
    assert_eq!(&frame.current.bytes[..4], &[b'a', b'a', b'b', 255]);
    let compare = MemoryOp::Compare(Address::Pointer(1), Address::Object(0), Value::Constant(3));
    assert_eq!(compare.eval(&mut frame, &[]), Ok(1));
    Ok(())
}

#[test]
fn pointer_arguments_share_live_storage_and_retired_frames_stay_inaccessible() -> io::Result<()> {
    let types = [Type::Bytes(4)];
    let caller = [
        Slot::new(69, true, 0, &types)?,
        Slot::new(65, false, 4, &types)?,
    ];
    let child = [
        Slot::new(65, false, 0, &types)?,
        Slot::new(69, true, 8, &types)?,
    ];
    let mut frame = Frame::new(&caller);
    let addr = MemoryOp::Gep(Address::Object(0), Value::Constant(1), 1)
        .eval(&mut frame, &[])
        .unwrap();
    frame.set(1, addr);
    frame.enter(&child, &[Value::Local(1)])?;
    assert_eq!(frame.pointer_integer(0)?, 0xffff_ffff_0000_0001);
    Address::Pointer(0).write(&mut frame, b"abc").unwrap();
    let retired = MemoryOp::Gep(Address::Object(1), Value::Constant(0), 1)
        .eval(&mut frame, &[])
        .unwrap();
    frame.leave()?;
    assert_eq!(Address::Pointer(1).read(&frame, 3), Ok(&b"abc"[..]));
    frame.enter(&child, &[Value::Constant(retired)])?;
    assert_eq!(
        Address::Pointer(0).read(&frame, 1),
        Err(MemoryFault::Bounds)
    );
    Ok(())
}

#[test]
fn allocated_bytes_require_initialization_and_enforce_object_bounds() -> io::Result<()> {
    let slots = [Slot::new(65, false, 0, &[])?, Slot::new(65, false, 8, &[])?];
    let mut frame = Frame::new(&slots);
    assert_eq!(frame.allocate(0)?, 0);
    let ptr = frame.allocate(4)?;
    frame.set(0, ptr);
    let below = MemoryOp::Gep(Address::Pointer(0), Value::Constant(u64::from(u32::MAX)), 1);
    assert_eq!(below.eval(&mut frame, &[]), Err(MemoryFault::Bounds));
    let addr = Address::Pointer(0);
    assert_eq!(addr.read(&frame, 1), Err(MemoryFault::Uninitialized));
    MemoryOp::Read(addr, Value::Constant(4))
        .eval(&mut frame, b"xy")
        .unwrap();
    assert_eq!(Address::Pointer(0).read(&frame, 2), Ok(&b"xy"[..]));
    assert_eq!(Address::Pointer(0).remaining(&frame), Ok(&b"xy"[..]));
    assert_eq!(
        Address::Pointer(0).read(&frame, 3),
        Err(MemoryFault::Uninitialized)
    );
    let out = MemoryOp::Gep(Address::Pointer(0), Value::Constant(3), 1)
        .eval(&mut frame, &[])
        .unwrap();
    frame.set(1, out);
    assert_eq!(
        Address::Pointer(1).write(&mut frame, b"ok"),
        Err(MemoryFault::Bounds)
    );
    frame.enter(&slots, &[Value::Local(0)])?;
    Address::Pointer(0).write(&mut frame, b"abcd").unwrap();
    frame.leave()?;
    assert_eq!(Address::Pointer(0).read(&frame, 4), Ok(&b"abcd"[..]));
    assert_eq!(
        frame
            .allocate(super::super::MAX_MEMBER_BYTES as usize)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    Ok(())
}

#[test]
fn cross_object_copy_validates_all_input_before_writing() -> io::Result<()> {
    let slots = [Slot::new(65, false, 0, &[])?, Slot::new(65, false, 8, &[])?];
    let mut frame = Frame::new(&slots);
    let len = 8200;
    for i in 0..2 {
        let ptr = frame.allocate(len)?;
        frame.set(i, ptr);
    }
    let fill = |i, value, n| {
        MemoryOp::Fill(
            Address::Pointer(i),
            Value::Constant(value),
            Value::Constant(n),
        )
    };
    fill(0, 1, len as u64 - 1).eval(&mut frame, &[]).unwrap();
    fill(1, 2, len as u64).eval(&mut frame, &[]).unwrap();
    let copy = MemoryOp::Transfer {
        dest: Address::Pointer(1),
        source: Address::Pointer(0),
        len: Value::Constant(len as u64),
        overlapping: false,
    };
    assert_eq!(copy.eval(&mut frame, &[]), Err(MemoryFault::Uninitialized));
    assert!(
        Address::Pointer(1)
            .read(&frame, len)
            .unwrap()
            .iter()
            .all(|&n| n == 2)
    );
    fill(0, 1, len as u64).eval(&mut frame, &[]).unwrap();
    assert_eq!(copy.eval(&mut frame, &[]), Ok(0));
    assert!(
        Address::Pointer(1)
            .read(&frame, len)
            .unwrap()
            .iter()
            .all(|&n| n == 1)
    );
    Ok(())
}

#[test]
fn narrow_length_needs_an_aligned_cell_with_unused_upper_bytes() -> io::Result<()> {
    let word = Slot::new(32, false, 0, &[])?;
    let adjacent = Slot::new(32, false, 4, &[])?;
    let padded = Slot::new(65, false, 4, &[])?;
    assert!(word.padded_i32_cell(Some(&padded)));
    assert!(!word.padded_i32_cell(Some(&adjacent)));
    assert!(!adjacent.padded_i32_cell(None));
    Ok(())
}

#[test]
fn symbolic_pointers_cannot_address_neighboring_locals() -> io::Result<()> {
    let types = [Type::Bytes(4)];
    let slots = [
        Slot::new(69, true, 0, &types)?,
        Slot::new(65, false, 4, &types)?,
    ];
    let mut frame = Frame::new(&slots);
    let load = MemoryOp::Load(Address::Pointer(1), Width(16));
    assert_eq!(load.eval(&mut frame, &[]), Err(MemoryFault::Null));
    let offset = |n| MemoryOp::Gep(Address::Object(0), Value::Constant(n), 1);
    for off in [3, 4, u32::MAX.into()] {
        let ptr = offset(off).eval(&mut frame, &[]).unwrap();
        frame.set(1, ptr);
        assert_eq!(load.eval(&mut frame, &[]), Err(MemoryFault::Bounds));
    }
    let ptr = offset(2).eval(&mut frame, &[]).unwrap();
    frame.set(1, ptr);
    let store = MemoryOp::Store(Address::Pointer(1), Value::Constant(0x1234), Width(16));
    assert_eq!(store.eval(&mut frame, &[]), Ok(0));
    assert_eq!(load.eval(&mut frame, &[]), Ok(0x1234));
    Ok(())
}
