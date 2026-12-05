use super::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(10);

fn fixed(value: u64, digits: usize) -> String {
    (0..digits)
        .map(|i| char::from(0x60 | ((value >> (4 * i)) & 0xf) as u8))
        .collect()
}

fn number(value: u64, literal: bool) -> String {
    let width = (64 - value.leading_zeros() as usize).div_ceil(4);
    let marker = if literal { b'@' } else { b'`' };
    format!(
        "{}{}",
        char::from(marker + width as u8),
        fixed(value, width)
    )
}

fn encoded_string(value: &[u8]) -> String {
    let encoded: String = value.iter().map(|&b| fixed(u64::from(b), 2)).collect();
    format!("|{}{encoded}", number(value.len() as u64, false))
}

// Assemble a local record with independent type IDs and a name beginning at a nonzero offset.
fn sample(calls: bool) -> Vec<String> {
    let n = |v| number(v, false);
    let c = |v| number(v, true);
    let data = b"-Local.Receipt\0";
    let mut head = String::from("ClamBC");
    for part in [
        n(7),
        n(0),
        encoded_string(b"lab\0"),
        n(0),
        n(256),
        n(56),
        n(0),
        n(0),
        encoded_string(b"test\0"),
        n(7),
        n(1),
        n(0x53e5493e9f3d1c30),
        fixed(42, 2),
    ] {
        head += &part;
    }
    head += ":4096";
    let mut types = format!("T{}", fixed(69, 2));
    for value in [
        fixed(1, 1),
        n(3),
        n(32),
        n(65),
        n(32),
        fixed(4, 1),
        n(data.len() as u64),
        n(8),
    ] {
        types += &value;
    }
    let api = format!(
        "E{}{}{}{}{}",
        n(5),
        n(1),
        n(5),
        n(69),
        encoded_string(b"setvirusname\0")
    );
    let mut globals = format!("G{}{}{}{}`{}", n(0), n(3), n(0), c(0), n(70));
    for &byte in data {
        globals += &c(u64::from(byte));
    }
    globals += &format!("`{}{}{}`", n(65), c(1), c(1));
    let mut entry = format!("A{}{}L{}", fixed(0, 1), n(32), n(u64::from(calls)));
    let mut block = String::from("B");
    if calls {
        entry += &format!("{}{}", n(32), fixed(0, 1));
        for v in [
            n(32),
            n(0),
            fixed(33, 2),
            fixed(2, 1),
            n(5),
            c(2),
            fixed(0, 1),
            c(13),
            fixed(4, 1),
        ] {
            block += &v;
        }
    }
    entry += &format!("F{}{}", n(if calls { 2 } else { 1 }), n(1));
    block += &format!("T{}{}{}{}E", fixed(19, 2), n(32), c(9), fixed(4, 1));
    vec![
        head,
        "Local.Trigger;Target:0;0;72656365697074".into(),
        types,
        api,
        globals,
        entry,
        block,
        "S".into(),
    ]
}

#[test]
fn typed_helper_arguments_require_exact_register_types() -> io::Result<()> {
    let types = [
        Type::Struct {
            packed: false,
            fields: vec![16, 32],
        },
        Type::Pointer(69),
    ];
    let slots = [
        Slot::new(66, false, 0, &types)?,
        Slot::new(67, false, 8, &types)?,
        Slot::new(70, false, 16, &types)?,
        Slot::new(32, false, 24, &types)?,
    ];
    let signatures = [Signature {
        args: vec![66, 70],
        result: Some(Width::WORD),
    }];
    let call = |first| {
        format!(
            "{}{}{}{}",
            fixed(2, 1),
            number(1, false),
            number(first, false),
            number(2, false)
        )
    };
    assert!(matches!(
        direct_call(&mut Cursor(call(0).as_bytes()), &slots, &signatures, 32, 3)?,
        Instruction::Call { .. }
    ));
    assert_eq!(
        direct_call(&mut Cursor(call(1).as_bytes()), &slots, &signatures, 32, 3)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    Ok(())
}

#[test]
fn resolves_names_from_compiled_bytes_and_checks_each_instruction() -> io::Result<()> {
    for calls in [true, false] {
        let module = sample(calls).join("\n");
        let program = Program::compile(module.as_bytes(), 213)?.unwrap();
        assert_eq!(program.trigger(), "Local.Trigger;Target:0;0;72656365697074");
        let mut steps = 0;
        assert_eq!(
            program.run(&[], &[0; 64], &[], false, TEST_TIMEOUT, || {
                steps += 1;
                Ok(())
            })?,
            calls.then_some("Local.Receipt")
        );
        assert_eq!(steps, if calls { 2 } else { 1 });
        assert!(
            program
                .run(&[], &[0; 64], &[], false, TEST_TIMEOUT, || Err(
                    io::Error::other("cancelled")
                ))
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn pdf_hook_qualifies_literal_trigger_and_preserves_return_status() -> io::Result<()> {
    let context = PdfHookContext {
        phase: super::super::PdfPhase::Pre,
        flags: None,
        objects: Some(&[]),
        start: 0,
        size: 0,
    };
    for calls in [false, true] {
        let mut module = sample(calls);
        module[0] = module[0].replacen(&number(LOGICAL_HOOK, false), &number(PDF_HOOK, false), 1);
        assert!(
            Program::compile(module.join("\n").as_bytes(), 213)?
                .unwrap()
                .is_pdf_hook()
        );
        module[1] = "ReceiptPdfHook;Target:0;0&1;72656365697074;7061706572".into();
        assert!(
            Program::compile(module.join("\n").as_bytes(), 213)?
                .unwrap()
                .is_pdf_hook()
        );
        module[1] = "ReceiptPdfHook;Target:0;0&1=2;72656365697074;7061706572".into();
        assert_eq!(
            Program::compile(module.join("\n").as_bytes(), 213)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        module[1] = "ReceiptPdfHook".into();
        module[6] = module[6].replace(
            &(number(9, true) + &fixed(4, 1) + "E"),
            &(number(BREAK_RESULT, true) + &fixed(4, 1) + "E"),
        );
        let program = Program::compile(module.join("\n").as_bytes(), 213)?.unwrap();
        assert!(program.is_pdf_hook());
        assert_eq!(
            program.run_pdf(&[], context, false, TEST_TIMEOUT, || Ok(()))?,
            if calls {
                PdfHookResult::Found("Local.Receipt")
            } else {
                PdfHookResult::Break
            }
        );
    }
    Ok(())
}

#[test]
fn checks_skip_windows_and_rejects_other_operations() {
    let text = sample(true).join("\n");
    assert!(Program::compile(text.as_bytes(), 55).unwrap().is_none());
    assert!(Program::compile(b"ClamBCai", 213).unwrap().is_none()); // Format 9.
    let mut unsupported = sample(true);
    unsupported[6] = unsupported[6].replacen(&fixed(33, 2), &fixed(49, 2), 1);
    assert_eq!(
        Program::compile(unsupported.join("\n").as_bytes(), 213)
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    let mut outside = sample(true);
    outside[6] = outside[6].replace(&number(13, true), &number(15, true));
    assert!(Program::compile(outside.join("\n").as_bytes(), 213).is_err());
    let mut missing = sample(true);
    missing.remove(6);
    assert!(Program::compile(missing.join("\n").as_bytes(), 213).is_err());
}

#[test]
fn executes_a_counted_loop_and_checks_cancellation_on_back_edges() -> io::Result<()> {
    let mut module = sample(true);
    let n = |v| number(v, false);
    let op = |ty, dest, opcode| format!("{}{}{}", n(ty), n(dest), fixed(opcode, 2));
    let byte = |v| number(v, true) + &fixed(1, 1);
    let jump = |block| format!("T{}{}", fixed(18, 2), n(block));
    let branch = |v, yes, no| format!("T{}{}{}{}", fixed(17, 2), n(v), n(yes), n(no));
    let mut entry = format!("A{}{}L{}", fixed(0, 1), n(32), n(3));
    for ty in [32, 8, 1] {
        entry += &(n(ty) + &fixed(0, 1));
    }
    module[5] = entry + "F" + &n(7) + &n(3);
    let hit = module[6].clone();
    module.splice(
        6..7,
        [
            "B".to_string() + &op(0, 0, 34) + &byte(3) + &n(1) + &jump(1),
            "B".to_string()
                + &op(8, 1, 2)
                + &n(1)
                + &byte(1)
                + &op(1, 2, 21)
                + &n(8)
                + &n(1)
                + &byte(0)
                + &branch(2, 2, 1),
            hit,
        ],
    );
    let program = Program::compile(module.join("\n").as_bytes(), 213)?.unwrap();
    let mut steps = 0;
    let result = program.run(&[], &[0; 64], &[], false, TEST_TIMEOUT, || {
        steps += 1;
        Ok(())
    })?;
    assert_eq!(result, Some("Local.Receipt"));
    assert_eq!(steps, 13);
    let mut steps = 0;
    let error = program
        .run(&[], &[0; 64], &[], false, TEST_TIMEOUT, || {
            steps += 1;
            if steps == 8 {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(())
            }
        })
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    for target in [0, 3] {
        let mut bad = module.clone();
        bad[7] = bad[7].replace(&branch(2, 2, 1), &branch(2, target, 1));
        assert!(Program::compile(bad.join("\n").as_bytes(), 213).is_err());
    }
    Ok(())
}

#[test]
fn expands_zero_byte_arrays_within_the_module_budget() -> io::Result<()> {
    let table = |count| {
        let mut row = "G".to_owned() + &number(0, false) + &number(count, false);
        for _ in 0..count {
            row += &(number(69, false) + "@`");
        }
        row
    };
    let row = table(1);
    let decoded = globals(Cursor(row.as_bytes()), &[Type::Bytes(7)], LOGICAL_HOOK)?;
    assert!(matches!(&decoded[..], [Global::Bytes(bytes, 0)] if bytes.as_ref() == [0;7]));
    let row = table(2);
    assert!(
        globals(
            Cursor(row.as_bytes()),
            &[Type::Bytes(MAX_MEMBER_BYTES as usize / 2 + 1)],
            LOGICAL_HOOK,
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn checks_forward_calls_and_returns_to_the_following_instruction() -> io::Result<()> {
    let n = |v| number(v, false);
    let word = |v| number(v, true) + &fixed(4, 1);
    let op = |ty, dest, opcode| n(ty) + &n(dest) + &fixed(opcode, 2);
    let call = |target, value: String| fixed(1, 1) + &n(target) + &value;
    let mut module = sample(true);
    let magic = n(0x53e5493e9f3d1c30);
    module[0] = module[0].replace(&(n(1) + &magic), &(n(2) + &magic));
    let slots = |types: &[u64]| {
        types
            .iter()
            .map(|&t| n(t) + &fixed(0, 1))
            .collect::<String>()
    };
    module[5] = "A".to_owned()
        + &fixed(0, 1)
        + &n(32)
        + "L"
        + &n(2)
        + &slots(&[32, 1])
        + "F"
        + &n(6)
        + &n(3);
    let hit = module[6].strip_suffix('E').unwrap().to_owned();
    let root = |target, value| {
        "B".to_owned()
            + &op(32, 0, 32)
            + &call(target, word(value))
            + &op(1, 1, 21)
            + &n(32)
            + &n(0)
            + &word(42)
            + "T"
            + &fixed(17, 2)
            + &n(1)
            + &n(1)
            + &n(2)
    };
    let helper = "A".to_owned()
        + &fixed(1, 1)
        + &n(32)
        + "L"
        + &n(1)
        + &slots(&[32, 32])
        + "F"
        + &n(2)
        + &n(1);
    let ret = "T".to_owned() + &fixed(19, 2) + &n(32) + &n(1) + "E";
    module.splice(
        6..7,
        [
            root(2, 41),
            hit,
            "BT".to_owned() + &fixed(19, 2) + &n(32) + &word(7) + "E",
            helper,
            "B".to_owned() + &op(32, 1, 1) + &n(0) + &word(1) + &ret,
        ],
    );
    let compile = |m: &[String]| Program::compile(m.join("\n").as_bytes(), 213).map(Option::unwrap);
    assert_eq!(
        compile(&module)?.run(&[], &[0; 64], &[], false, TEST_TIMEOUT, || Ok(()))?,
        Some("Local.Receipt")
    );
    module[6] = root(2, 40);
    assert_eq!(
        compile(&module)?.run(&[], &[0; 64], &[], false, TEST_TIMEOUT, || Ok(()))?,
        None
    );
    module[6] = root(3, 41);
    assert!(compile(&module).is_err());
    module[6] = root(2, 41);
    module[10] = "B".to_owned() + &op(32, 1, 32) + &call(2, n(0)) + &ret;
    let error = compile(&module)?
        .run(&[], &[0; 64], &[], false, TEST_TIMEOUT, || Ok(()))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    Ok(())
}

#[test]
fn preserves_signedness_width_and_arithmetic_faults() {
    for bits in [1, 8, 16, 32, 64] {
        let w = Width(bits);
        let max = w.mask();
        assert_eq!(Binary::Add.eval(w, max, 1), Some(0));
        assert_eq!(Binary::Sub.eval(w, 0, 1), Some(max));
        assert_eq!(Binary::Ult.eval(w, max, 0), Some(0));
        assert_eq!(Binary::Slt.eval(w, max, 0), Some(u64::from(bits != 1)));
        assert_eq!(Binary::UDiv.eval(w, 1, 0), None);
    }
    assert_eq!(Binary::SDiv.eval(Width(8), 250, 2), Some(253));
    assert_eq!(Binary::SRem.eval(Width(16), 65531, 2), Some(65535));
    assert_eq!(Binary::AShr.eval(Width(16), 0x8000, 1), Some(0xc000));
    assert_eq!(Binary::Shl.eval(Width(8), 1, 9), None);
    assert_eq!(Binary::SDiv.eval(Width(64), 1 << 63, u64::MAX), None);
}

#[test]
fn decodes_scalar_casts_and_select() -> io::Result<()> {
    let slots = [8, 16, 32, 1, 64]
        .into_iter()
        .enumerate()
        .map(|(i, w)| Slot::new(w, false, i * 8, &[]))
        .collect::<io::Result<Vec<_>>>()?;
    let mut locals = Frame::new(&slots);
    locals.set(0, 0xfb);
    let n = |v| number(v, false);
    let write = |outputs: &mut Frame<'_>, ty, dest, opcode, args: String| -> io::Result<()> {
        let text = n(ty) + &n(dest) + &fixed(opcode, 2) + &args;
        let mut line = Cursor(text.as_bytes());
        let Instruction::Write(i, expr) = instruction(
            &mut line,
            &slots,
            &Decode {
                signatures: &[],
                types: &[],
                apis: &[],
                globals: &[],
                engine_level: 213,
            },
            &mut 0,
        )?
        else {
            panic!("expected scalar result")
        };
        field(line.end())?;
        let result = expr
            .eval(
                outputs,
                &Scan {
                    input: &[],
                    offsets: &[0; 64],
                    counts: &[],
                    debug: false,
                    pdf: None,
                    output: None,
                    extract: None,
                    has_entry: Default::default(),
                    pe: Default::default(),
                },
                &mut None,
                &mut || Ok(()),
            )?
            .unwrap();
        outputs.set(i, result);
        Ok(())
    };
    write(&mut locals, 16, 1, 15, n(0))?; // Sign-extend i8 -5.
    write(&mut locals, 32, 2, 16, n(1))?; // Zero-extend i16.
    write(&mut locals, 1, 3, 14, n(2))?; // Truncate to the low bit.
    write(&mut locals, 64, 4, 15, n(3))?;
    let choices = n(3) + &n(2) + &number(7, true) + &fixed(4, 1);
    write(&mut locals, 32, 2, 31, choices.clone())?;
    assert_eq!(
        [0, 1, 2, 3, 4].map(|i| locals.get(i)),
        [0xfb, 0xfffb, 0xfffb, 1, u64::MAX]
    );
    locals.set(3, 0);
    write(&mut locals, 32, 2, 31, choices)?;
    assert_eq!(locals.get(2), 7);
    Ok(())
}

#[test]
fn reads_checked_host_data_with_the_stock_search_window() {
    let offsets = [123; 64];
    let mut input = vec![0xff; 8192];
    input[4095..4097].copy_from_slice(b"ab");
    input[5010..5012].copy_from_slice(b"ab");
    let read = |expr: Expression| {
        expr.eval(
            &mut Frame::new(&[]),
            &Scan {
                input: &input,
                offsets: &offsets,
                counts: &[],
                debug: false,
                pdf: None,
                output: None,
                extract: None,
                has_entry: Default::default(),
                pe: Default::default(),
            },
            &mut None,
            &mut || Ok(()),
        )
        .unwrap()
    };
    assert_eq!(read(Expression::FileByte(Value::Constant(0))), Some(255));
    assert_eq!(
        read(Expression::FileByte(Value::Constant(8192))),
        Some(u32::MAX.into())
    );
    assert_eq!(read(Expression::MatchOffset(63)), Some(123));
    let find = |limit| {
        read(Expression::Find(
            Address::Constant(b"ab".as_slice().into(), 0),
            Value::Constant(2),
            Some(Value::Constant(limit)),
        ))
    };
    assert_eq!(find(5011), Some(u32::MAX.into()));
    assert_eq!(find(5012), Some(5010));
    assert_eq!(find(u32::MAX.into()), Some(u32::MAX.into()));
}

#[test]
fn polls_cancellation_during_a_single_host_search() {
    let input = vec![b'-'; 65 * FIND_WINDOW];
    let search = Expression::Find(
        Address::Constant(b"ABC".as_slice().into(), 0),
        Value::Constant(3),
        None,
    );
    let error = search
        .eval(
            &mut Frame::new(&[]),
            &Scan {
                input: &input,
                offsets: &[0; 64],
                counts: &[],
                debug: false,
                pdf: None,
                output: None,
                extract: None,
                has_entry: Default::default(),
                pe: Default::default(),
            },
            &mut None,
            &mut || Err(io::ErrorKind::Interrupted.into()),
        )
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
}

#[test]
#[ignore = "requires the pinned upstream harmless CBC fixture"]
fn stock_marker() -> io::Result<()> {
    let path = std::env::var_os("BARNACLE_CBC_FIXTURE")
        .ok_or_else(|| io::Error::other("set BARNACLE_CBC_FIXTURE to the pinned stock fixture"))?;
    let data = std::fs::read(path)?;
    let program = Program::compile(&data, 213)?.unwrap();
    assert_eq!(
        program.run(&[], &[0; 64], &[], false, TEST_TIMEOUT, || Ok(()))?,
        Some("BC.Clamav-Unit-Test-Signature")
    );
    Ok(())
}
