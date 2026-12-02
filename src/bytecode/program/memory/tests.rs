use super::*;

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
        assert_eq!(scalar_record_size(&[8, 16, 32, 64])?, 15);
    }
    Ok(())
}

#[test]
fn entry_frame_pointer_integer_requires_original_registration() -> io::Result<()> {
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
    frame.leave();
    assert_eq!(
        frame.pointer_integer(2).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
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
    frame.leave();
    let id = frame.current.base;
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
    assert_eq!(
        frame.pointer_integer(0).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    Address::Pointer(0).write(&mut frame, b"abc").unwrap();
    let retired = MemoryOp::Gep(Address::Object(1), Value::Constant(0), 1)
        .eval(&mut frame, &[])
        .unwrap();
    frame.leave();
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
    frame.leave();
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
