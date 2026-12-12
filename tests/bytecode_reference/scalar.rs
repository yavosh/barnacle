//! Generate private logical CBCs for harmless text receipts.
use std::fmt::Write;

pub const NAME: &str = "Local.Bytecode.Receipt";
pub const EXTRACTED_NOTE: &[u8] = b"Ordinary extracted ledger note";
const RECEIPT_TRIGGER: &str = "0;72656365697074";
const ADDRESSABLE: u64 = 1 << 15;
const READ: u64 = 2;
const SEEK: u64 = 4;
const SET_NAME: u64 = 5;
const DEBUG_STRING: u64 = 6;
const DEBUG_UINT: u64 = 7;
const PE_RAW_OFFSET: u64 = 15;
const FIND: u64 = 16;
const BYTE_AT: u64 = 17;
const ALLOCATE: u64 = 18;
const PE_SECTION: u64 = 20;
const READ_NUMBER: u64 = 23;
const RUNTIME_ERROR: u64 = 42;
const MEMORY_SEARCH: u64 = 51;
const DEBUG_START: u64 = 54;
const DEBUG_BYTES: u64 = 55;
const FIND_LIMIT: u64 = 65;
const ENGINE_LEVEL: u64 = 66;

fn fixed(value: u64, digits: usize) -> String {
    (0..digits)
        .map(|position| char::from(0x60 | ((value >> (position * 4)) & 15) as u8))
        .collect()
}

fn number(value: u64) -> String {
    let digits = (64 - value.leading_zeros()).div_ceil(4) as usize;
    format!(
        "{}{}",
        char::from(0x60 + digits as u8),
        fixed(value, digits)
    )
}

fn immediate(value: u64, width: u64) -> String {
    let mut encoded = number(value).into_bytes();
    encoded[0] -= 0x20;
    let mut encoded = String::from_utf8(encoded).unwrap();
    if width != 0 {
        encoded += &fixed(width, 1);
    }
    encoded
}

fn string(value: &str) -> String {
    let encoded: String = value
        .bytes()
        .chain([0])
        .map(|byte| fixed(u64::from(byte), 2))
        .collect();
    format!("|{}{encoded}", number(value.len() as u64 + 1))
}

fn op(width: u64, output: u64, opcode: u64, args: &[String]) -> String {
    format!(
        "{}{}{}{}",
        number(width),
        number(output),
        fixed(opcode, 2),
        args.concat()
    )
}

fn call(output: u64, id: u64, args: &[String]) -> String {
    call_with_type(32, output, id, args)
}

fn call_with_type(ty: u64, output: u64, id: u64, args: &[String]) -> String {
    let arguments = fixed(args.len() as u64, 1) + &number(id) + &args.concat();
    op(ty, output, 33, &[arguments])
}

fn call_direct(output: u64, id: u64, args: &[String]) -> String {
    let arguments = fixed(args.len() as u64, 1) + &number(id) + &args.concat();
    op(32, output, 32, &[arguments])
}

fn branch(condition: u64, yes: u64, no: u64) -> String {
    format!(
        "T{}{}{}{}",
        fixed(17, 2),
        number(condition),
        number(yes),
        number(no)
    )
}

fn ret() -> String {
    format!("T{}{}{}", fixed(19, 2), number(32), immediate(7, 4))
}

fn ret_local(local: u64) -> String {
    format!("T{}{}{}", fixed(19, 2), number(32), number(local))
}

fn report(output: u64) -> String {
    call(
        output,
        SET_NAME,
        &[pointer(2), immediate(NAME.len() as u64, 4)],
    )
}

fn pointer(index: u64) -> String {
    immediate(index, 0) + "`"
}

fn callable(params: &[u64]) -> String {
    let mut row = fixed(1, 1) + &number(params.len() as u64);
    for &width in params {
        row += &number(width);
    }
    row
}

fn array(len: usize, width: u64) -> String {
    fixed(4, 1) + &number(len as u64) + &number(width)
}

fn global_array(output: &mut String, type_id: u64, contents: &[u8]) {
    *output += &number(type_id);
    for &byte in contents {
        *output += &immediate(u64::from(byte), 0);
    }
    output.push('`');
}

fn global_pointer(output: &mut String, type_id: u64, base: u64, displacement: u64) {
    *output += &number(type_id);
    *output += &immediate(displacement, 0);
    *output += &immediate(base, 0);
    output.push('`');
}

fn image(
    trigger: &str,
    types: &[String],
    apis: &[(u64, u64, &str)],
    globals: String,
    locals: &[u64],
    blocks: &[Vec<String>],
) -> String {
    module(
        trigger,
        types,
        apis,
        globals,
        &[Function {
            args: 0,
            slots: locals,
            blocks,
        }],
    )
}

struct Function<'a> {
    args: usize,
    slots: &'a [u64],
    blocks: &'a [Vec<String>],
}

fn module(
    trigger: &str,
    types: &[String],
    apis: &[(u64, u64, &str)],
    globals: String,
    functions: &[Function<'_>],
) -> String {
    program(
        256,
        &format!("Local.Receipt.Trigger.{{}};Target:0;{trigger}"),
        types,
        apis,
        globals,
        functions,
    )
}

fn program(
    hook: u64,
    title: &str,
    types: &[String],
    apis: &[(u64, u64, &str)],
    globals: String,
    functions: &[Function<'_>],
) -> String {
    let mut head = String::from("ClamBC");
    for field in [
        number(7),
        number(0),
        string("Barnacle"),
        number(0),
        number(hook),
        number(56),
        number(0),
        number(0),
        string("Barnacle Rust fixture"),
        number(5 + types.len() as u64),
        number(functions.len() as u64),
        number(0x53e5493e9f3d1c30),
        fixed(42, 2),
    ] {
        head += &field;
    }
    let mut api = format!(
        "E{}{}",
        number(apis.last().unwrap().0),
        number(apis.len() as u64)
    );
    for &(id, type_id, name) in apis {
        api += &(number(id) + &number(type_id) + &string(name));
    }
    let mut cbc = format!(
        "{head}:4096\n{title}\nT{}{}\n{api}\n{globals}\n",
        fixed(69, 2),
        types.concat()
    );
    for function in functions {
        write!(
            cbc,
            "A{}{}L{}",
            fixed(function.args as u64, 1),
            number(32),
            number((function.slots.len() - function.args) as u64)
        )
        .unwrap();
        for &local in function.slots {
            cbc += &(number(local & !ADDRESSABLE) + &fixed(u64::from(local & ADDRESSABLE != 0), 1));
        }
        let instructions: usize = function.blocks.iter().map(Vec::len).sum();
        writeln!(
            cbc,
            "F{}{}",
            number(instructions as u64),
            number(function.blocks.len() as u64)
        )
        .unwrap();
        for (i, block) in function.blocks.iter().enumerate() {
            let end = if i + 1 == function.blocks.len() {
                "E"
            } else {
                ""
            };
            writeln!(cbc, "B{}{end}", block.concat()).unwrap();
        }
    }
    cbc += "S\n";
    cbc
}

pub struct PdfProbe {
    pub phase: u64,
    pub flags: u64,
    pub first_offset: Option<usize>,
    pub first_size: usize,
    pub first_byte: u8,
    pub stop_pdf: bool,
}

pub fn pdf_hook(probe: PdfProbe) -> String {
    pdf_hook_named(probe, NAME)
}

pub fn pdf_hook_named(probe: PdfProbe, name: &str) -> String {
    pdf_hook_probe(probe, name, false)
}

pub fn pdf_hook_local_metadata(probe: PdfProbe) -> String {
    pdf_hook_probe(probe, NAME, true)
}

fn pdf_hook_probe(probe: PdfProbe, name: &str, match_metadata: bool) -> String {
    const DCONF_LEVEL: u64 = 67;
    const PDF_FLAGS: u64 = 78;
    const PDF_LOOKUP: u64 = 80;
    const PDF_SIZE: u64 = 81;
    const PDF_OFFSET: u64 = 86;
    const PDF_PHASE: u64 = 87;
    let equals = |dest, value| op(1, dest, 21, &[number(32), number(0), immediate(value, 4)]);
    let invalid = u64::from(u32::MAX);
    let mut checks = Vec::new();
    for (api, arg, value) in [
        (DCONF_LEVEL, None, 213),
        (PDF_FLAGS, None, probe.flags),
        (
            PDF_LOOKUP,
            Some(1 << 8),
            if probe.first_offset.is_some() {
                0
            } else {
                invalid
            },
        ),
        (PDF_LOOKUP, Some(120 << 8), invalid),
        (PDF_SIZE, Some(0), probe.first_size as u64),
        (
            PDF_OFFSET,
            Some(0),
            probe.first_offset.map_or(invalid, |i| i as u64),
        ),
        (BYTE_AT, Some(0), u64::from(probe.first_byte)),
    ] {
        let args = arg.map(|value| immediate(value, 4));
        checks.push(call(0, api, args.as_slice()));
        checks.push(equals(2, value));
        checks.push(op(1, 1, 11, &[number(1), number(2)]));
    }
    let mut globals = if match_metadata {
        named_globals(0x8005, 9, 72, name)
    } else {
        named_globals(0, 3, 72, name)
    };
    if match_metadata {
        // Inspect both literal slots and one unused slot in the fresh hook context.
        for slot in [0, 1, 63] {
            global_pointer(&mut globals, 67, 0x8000, slot * 4);
            global_pointer(&mut globals, 67, 0x8005, slot * 4);
        }
        for index in 3..9 {
            checks.push(op(32, 0, 39, &[pointer(index)]));
            checks.push(equals(2, 0));
            checks.push(op(1, 1, 11, &[number(1), number(2)]));
        }
    }
    checks.push(branch(1, 2, 3));
    let success = if probe.stop_pdf {
        vec![format!(
            "T{}{}{}",
            fixed(19, 2),
            number(32),
            immediate(0xcea5e, 4)
        )]
    } else {
        vec![
            call(0, SET_NAME, &[pointer(2), immediate(name.len() as u64, 4)]),
            ret(),
        ]
    };
    program(
        258,
        "Local.Receipt.PdfHook",
        &[
            callable(&[32, 65, 32]),
            callable(&[32]),
            callable(&[32, 32]),
            array(name.len() + 1, 8),
        ],
        &[
            (SET_NAME, 69, "setvirusname"),
            (BYTE_AT, 71, "file_byteat"),
            (DCONF_LEVEL, 70, "engine_dconf_level"),
            (PDF_FLAGS, 70, "pdf_get_flags"),
            (PDF_LOOKUP, 71, "pdf_lookupobj"),
            (PDF_SIZE, 71, "pdf_getobjsize"),
            (PDF_OFFSET, 71, "pdf_get_offset"),
            (PDF_PHASE, 70, "pdf_get_phase"),
        ],
        globals,
        &[Function {
            args: 0,
            slots: &[32, 1, 1],
            blocks: &[
                vec![
                    call(0, PDF_PHASE, &[]),
                    equals(1, probe.phase),
                    branch(1, 1, 3),
                ],
                checks,
                success,
                vec![ret()],
            ],
        }],
    )
}

fn name_globals(max_host: u64, globals_count: u64, name_type: u64) -> String {
    named_globals(max_host, globals_count, name_type, NAME)
}

fn named_globals(max_host: u64, globals_count: u64, name_type: u64, name: &str) -> String {
    let mut row = format!(
        "G{}{}{}@`",
        number(max_host),
        number(globals_count),
        number(0)
    );
    let contents = [name.as_bytes(), &[0]].concat();
    global_array(&mut row, name_type, &contents);
    global_pointer(&mut row, 65, 1, 0);
    row
}

pub fn match_icon(target: u8, prefilter: Option<&str>, group: &[u8], expected: u32) -> String {
    let mut globals = name_globals(0, 5, 71);
    global_array(&mut globals, 72, group);
    global_pointer(&mut globals, 65, 3, 0);
    let conditions = prefilter.map_or_else(String::new, |g| format!(",IconGroup1:{g}"));
    program(
        256,
        &format!("Local.Icon.Trigger.{{}};Engine:81-255,Target:{target}{conditions};0;0:4d5a"),
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 65, 32, 65, 32]),
            array(NAME.len() + 1, 8),
            array(group.len(), 8),
        ],
        &[(SET_NAME, 69, "setvirusname"), (89, 70, "matchicon")],
        globals,
        &[Function {
            args: 0,
            slots: &[32, 1],
            blocks: &[
                vec![
                    call(
                        0,
                        89,
                        &[
                            pointer(4),
                            immediate(0, 4),
                            pointer(4),
                            immediate(group.len() as u64, 4),
                        ],
                    ),
                    op(
                        1,
                        1,
                        21,
                        &[number(32), number(0), immediate(u64::from(expected), 4)],
                    ),
                    branch(1, 1, 2),
                ],
                vec![report(0), ret()],
                vec![ret()],
            ],
        }],
    )
}

pub fn pe_all_break() -> String {
    program(
        259,
        "Local.Receipt.Stop.{};Target:1;0;544:72656365697074",
        &[callable(&[32, 65, 32]), array(NAME.len() + 1, 8)],
        &[(SET_NAME, 69, "setvirusname")],
        name_globals(0x8000, 3, 70),
        &[Function {
            args: 0,
            slots: &[32],
            blocks: &[vec![format!(
                "T{}{}{}",
                fixed(19, 2),
                number(32),
                immediate(0xcea5e, 4)
            )]],
        }],
    )
}

pub enum WriteFinish {
    Return,
    Result(u32),
    Report,
    Check(u32),
    Abort,
}

pub fn write_probe(finish: WriteFinish) -> String {
    output_probe(
        256,
        &format!("Local.Receipt.Trigger.{{}};Target:0;{RECEIPT_TRIGGER}"),
        finish,
    )
}

/// Print the marker only if the selected explicit extraction returned the expected code.
pub fn extract_segments(first: &[u8], tail: &[u8], flush_tail: bool, expected: u32) -> String {
    const WRITE: u64 = 3;
    const EXTRACT_NEW: u64 = 22;
    let mut globals = name_globals(0, 7, 70);
    for (ty, data) in [(72, first), (73, tail)] {
        global_array(&mut globals, ty, if data.is_empty() { &[0] } else { data });
    }
    global_pointer(&mut globals, 65, 3, 0);
    global_pointer(&mut globals, 65, 4, 0);
    let mut ops = Vec::new();
    if !first.is_empty() {
        ops.push(call(
            0,
            WRITE,
            &[pointer(5), immediate(first.len() as u64, 4)],
        ));
    }
    ops.push(call(1, EXTRACT_NEW, &[immediate(101, 4)]));
    if !tail.is_empty() {
        ops.push(call(
            0,
            WRITE,
            &[pointer(6), immediate(tail.len() as u64, 4)],
        ));
    }
    if flush_tail {
        ops.push(call(1, EXTRACT_NEW, &[immediate(102, 4)]));
    }
    ops.push(op(
        1,
        2,
        21,
        &[number(32), number(1), immediate(expected.into(), 4)],
    ));
    ops.push(branch(2, 1, 2));
    program(
        257,
        "Local.Receipt.Extract.{};Target:1;0;544:72656365697074",
        &[
            callable(&[32, 65, 32]),
            array(NAME.len() + 1, 8),
            callable(&[32, 32]),
            array(first.len().max(1), 8),
            array(tail.len().max(1), 8),
        ],
        &[
            (WRITE, 69, "write"),
            (DEBUG_UINT, 71, "debug_print_uint"),
            (EXTRACT_NEW, 71, "extract_new"),
        ],
        globals,
        &[Function {
            args: 0,
            slots: &[32, 32, 1],
            blocks: &[
                ops,
                vec![call(0, DEBUG_UINT, &[immediate(871035284, 4)]), ret()],
                vec![ret()],
            ],
        }],
    )
}

pub fn output_probe(hook: u64, title: &str, finish: WriteFinish) -> String {
    const WRITE: u64 = 3;
    let split = 11;
    let mut globals = name_globals(0, 6, 70);
    global_array(&mut globals, 71, EXTRACTED_NOTE);
    global_pointer(&mut globals, 65, 3, 0);
    global_pointer(&mut globals, 65, 3, split);
    let mut instructions = vec![
        call(0, WRITE, &[pointer(4), immediate(split, 4)]),
        call(
            1,
            WRITE,
            &[
                pointer(5),
                immediate(EXTRACTED_NOTE.len() as u64 - split, 4),
            ],
        ),
    ];
    let blocks = match finish {
        WriteFinish::Check(second) => {
            instructions.extend([
                op(1, 3, 21, &[number(32), number(0), immediate(split, 4)]),
                op(
                    1,
                    4,
                    21,
                    &[number(32), number(1), immediate(second.into(), 4)],
                ),
                op(1, 3, 11, &[number(3), number(4)]),
                branch(3, 1, 2),
            ]);
            vec![instructions, vec![report(2), ret()], vec![ret()]]
        }
        other => {
            if matches!(other, WriteFinish::Report) {
                instructions.push(report(2));
            }
            instructions.push(match other {
                WriteFinish::Abort => format!("T{}", fixed(45, 2)),
                WriteFinish::Result(value) => format!(
                    "T{}{}{}",
                    fixed(19, 2),
                    number(32),
                    immediate(value.into(), 4)
                ),
                _ => ret(),
            });
            vec![instructions]
        }
    };
    program(
        hook,
        title,
        &[
            callable(&[32, 65, 32]),
            array(NAME.len() + 1, 8),
            array(EXTRACTED_NOTE.len(), 8),
        ],
        &[(WRITE, 69, "write"), (SET_NAME, 69, "setvirusname")],
        globals,
        &[Function {
            args: 0,
            slots: &[32, 32, 32, 1, 1],
            blocks: &blocks,
        }],
    )
}

pub fn pe_fields(hook: u64, resource_rva: u64) -> String {
    let mut globals = name_globals(0x8005, 18, 71);
    global_pointer(&mut globals, 67, 0x8000, 0);
    global_pointer(&mut globals, 67, 0x8005, 0);
    for offset in [4, 52, 280, 632] {
        global_pointer(&mut globals, 67, 0x8003, offset);
    }
    for offset in [32, 264] {
        global_pointer(&mut globals, 66, 0x8003, offset);
    }
    global_pointer(&mut globals, 67, 0x8003, 60);
    global_pointer(&mut globals, 67, 0x8003, 392);
    global_pointer(&mut globals, 67, 0x8003, 396);
    global_pointer(&mut globals, 67, 0x8003, 148);
    global_pointer(&mut globals, 67, 0x8003, 152);
    global_pointer(&mut globals, 67, 0x8003, 520);
    global_pointer(&mut globals, 67, 0x8003, 524);
    let equals = |dest, value| op(1, dest, 21, &[number(32), number(0), immediate(value, 4)]);
    let combine = || op(1, 1, 11, &[number(1), number(2)]);
    let mut checks = vec![
        call(0, PE_RAW_OFFSET, &[immediate(0x1020, 4)]),
        equals(1, 544),
        call(0, BYTE_AT, &[immediate(551, 4)]),
        equals(2, u64::from(b'Y')),
        combine(),
    ];
    // Match counts, entry metadata, BaseOfData, and all three resource-directory copies.
    for (index, expected) in [
        (3, 0),
        (4, 0),
        (5, 544),
        (6, 0x1020),
        (7, 0x1020),
        (8, 128),
        (11, 0x2000),
        (12, resource_rva),
        (13, if resource_rva == 0 { 0 } else { 16 }),
        (14, resource_rva),
        (15, if resource_rva == 0 { 0 } else { 16 }),
        (16, resource_rva),
        (17, if resource_rva == 0 { 0 } else { 16 }),
    ] {
        checks.extend([
            op(32, 0, 39, &[pointer(index)]),
            equals(2, expected),
            combine(),
        ]);
    }
    for (index, expected) in [(9, 224), (10, 0x10b)] {
        checks.extend([
            op(16, 3, 39, &[pointer(index)]),
            op(1, 2, 21, &[number(16), number(3), immediate(expected, 2)]),
            combine(),
        ]);
    }
    checks.push(branch(1, 1, 2));
    program(
        hook,
        "Local.Receipt.Prefilter.{};Target:1;0;544:72656365697074",
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32]),
            array(NAME.len() + 1, 8),
            array(64, 32),
        ],
        &[
            (SET_NAME, 69, "setvirusname"),
            (PE_RAW_OFFSET, 70, "pe_rawaddr"),
            (BYTE_AT, 70, "file_byteat"),
        ],
        globals,
        &[Function {
            args: 0,
            slots: &[32, 1, 1, 16],
            blocks: &[checks, vec![report(0), ret()], vec![ret()]],
        }],
    )
}

/// Read the byte after the first trigger and compare the reported engine level.
pub fn first_match() -> String {
    let mut globals = name_globals(0x8005, 5, 72);
    global_pointer(&mut globals, 67, 0x8005, 0);
    global_pointer(&mut globals, 67, 0x8005, 4);
    image(
        "0&(1=0|1>0);72656365697074;6472616674",
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32]),
            callable(&[32]),
            array(NAME.len() + 1, 8),
            array(64, 32),
        ],
        &[
            (SET_NAME, 69, "setvirusname"),
            (BYTE_AT, 70, "file_byteat"),
            (ENGINE_LEVEL, 71, "engine_functionality_level"),
        ],
        globals,
        &[32, 32, 32, 1, 32, 1, 1, 32, 1, 1, 32],
        &[
            vec![
                op(32, 0, 39, &[pointer(3)]),
                op(32, 1, 1, &[number(0), immediate(7, 4)]),
                call(2, BYTE_AT, &[number(1)]),
                op(
                    1,
                    3,
                    21,
                    &[number(32), number(2), immediate(u64::from(b'Y'), 4)],
                ),
                call(4, ENGINE_LEVEL, &[]),
                op(1, 5, 21, &[number(32), number(4), immediate(213, 4)]),
                op(1, 6, 11, &[number(3), number(5)]),
                op(32, 7, 39, &[pointer(4)]),
                op(
                    1,
                    8,
                    21,
                    &[number(32), number(7), immediate(0xffff_fffe, 4)],
                ),
                op(1, 9, 11, &[number(6), number(8)]),
                branch(9, 1, 2),
            ],
            vec![report(10), ret()],
            vec![ret()],
        ],
    )
}

/// Scan fixed read windows for a tiny public marker while respecting an absolute limit.
pub fn find() -> String {
    let mut globals = name_globals(0, 5, 71);
    global_array(&mut globals, 72, b"ABC");
    global_pointer(&mut globals, 65, 3, 0);
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 65, 32, 32]),
            array(NAME.len() + 1, 8),
            array(3, 8),
        ],
        &[
            (SET_NAME, 69, "setvirusname"),
            (FIND_LIMIT, 70, "file_find_limit"),
        ],
        globals,
        &[32, 1, 32],
        &[
            vec![
                call(
                    0,
                    FIND_LIMIT,
                    &[pointer(4), immediate(3, 4), immediate(4_105, 4)],
                ),
                op(
                    1,
                    1,
                    22,
                    &[number(32), number(0), immediate(u64::from(u32::MAX), 4)],
                ),
                branch(1, 1, 2),
            ],
            vec![report(2), ret()],
            vec![ret()],
        ],
    )
}

/// End after a bounded counter loop, even when the entire bytecode timeout is available.
pub fn counted_loop(iterations: u64) -> String {
    image(
        RECEIPT_TRIGGER,
        &[callable(&[32, 65, 32]), array(NAME.len() + 1, 8)],
        &[(SET_NAME, 69, "setvirusname")],
        name_globals(0, 3, 70),
        &[32, 1, 32],
        &[
            vec![
                op(32, 0, 1, &[immediate(0, 4), immediate(0, 4)]),
                format!("T{}{}", fixed(18, 2), number(1)),
            ],
            vec![
                op(32, 0, 1, &[number(0), immediate(1, 4)]),
                op(1, 1, 25, &[number(32), number(0), immediate(iterations, 4)]),
                branch(1, 1, 2),
            ],
            vec![report(2), ret()],
        ],
    )
}

/// Compare the stock interpreter's signed i1 and sign-extension behavior.
pub fn scalar_widths() -> String {
    image(
        RECEIPT_TRIGGER,
        &[callable(&[32, 65, 32]), array(NAME.len() + 1, 8)],
        &[(SET_NAME, 69, "setvirusname")],
        name_globals(0, 3, 70),
        &[1, 32, 1, 1, 1, 1, 32],
        &[
            vec![
                op(1, 0, 11, &[immediate(1, 1), immediate(1, 1)]),
                op(32, 1, 15, &[number(0)]),
                op(
                    1,
                    2,
                    21,
                    &[number(32), number(1), immediate(u64::from(u32::MAX), 4)],
                ),
                op(1, 3, 30, &[number(1), number(0), immediate(0, 1)]),
                op(1, 4, 13, &[number(3), immediate(1, 1)]),
                op(1, 5, 11, &[number(2), number(4)]),
                branch(5, 1, 2),
            ],
            vec![report(6), ret()],
            vec![ret()],
        ],
    )
}

/// Seek past the trigger, read a word into an addressable local, and interpret it.
pub fn read_word() -> String {
    let mut read = vec![
        call(2, SEEK, &[immediate(7, 4), immediate(0, 4)]),
        op(65, 1, 36, &[number(73), number(0), immediate(0, 4)]),
        call(3, READ, &[number(1), immediate(2, 4)]),
        op(16, 4, 39, &[number(1)]),
        op(16, 5, 46, &[number(4)]),
        op(1, 6, 44, &[]),
        op(16, 7, 31, &[number(6), number(4), number(5)]),
        // The pointer moves by one byte, then STORE overwrites that byte.
        op(65, 8, 35, &[number(65), number(1), immediate(1, 4)]),
        op(8, 0, 38, &[immediate(u64::from(b'Y'), 1), number(8)]),
        op(8, 9, 39, &[number(8)]),
        // A zero-distance seek observes the position reached by the read.
        call(10, SEEK, &[immediate(0, 4), immediate(1, 4)]),
    ];
    for (destination, width, value, expected) in [
        (11, 32, 2, 7),
        (12, 32, 3, 2),
        (13, 16, 7, 0x4142),
        (14, 8, 9, u64::from(b'Y')),
        (15, 32, 10, 9),
    ] {
        read.push(op(
            1,
            destination,
            21,
            &[number(width), number(value), immediate(expected, width / 8)],
        ));
    }
    for (dest, left, right) in [(16, 11, 12), (17, 13, 14), (18, 16, 17), (19, 18, 15)] {
        read.push(op(1, dest, 11, &[number(left), number(right)]));
    }
    read.push(branch(19, 1, 2));
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32, 32]),
            array(NAME.len() + 1, 8),
            array(2, 8),
            fixed(5, 1) + &number(72),
        ],
        &[
            (READ, 69, "read"),
            (SEEK, 70, "seek"),
            (SET_NAME, 69, "setvirusname"),
        ],
        name_globals(0, 3, 71),
        &[
            ADDRESSABLE | 72,
            65,
            32,
            32,
            16,
            16,
            1,
            16,
            65,
            8,
            32,
            1,
            1,
            1,
            1,
            1,
            1,
            1,
            1,
            1,
            32,
        ],
        &[read, vec![report(20), ret()], vec![ret()]],
    )
}

/// Search from EOF minus four and confirm that searching leaves the cursor at that position.
pub fn cursor_search() -> String {
    let mut globals = name_globals(0, 5, 71);
    global_array(&mut globals, 72, b"ABC");
    global_pointer(&mut globals, 65, 3, 0);
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32, 32]),
            array(NAME.len() + 1, 8),
            array(3, 8),
        ],
        &[
            (SEEK, 70, "seek"),
            (SET_NAME, 69, "setvirusname"),
            (FIND, 69, "file_find"),
        ],
        globals,
        &[32, 32, 32, 1, 1, 1, 32],
        &[
            vec![
                call(
                    0,
                    SEEK,
                    &[immediate(u64::from((-4i32) as u32), 4), immediate(2, 4)],
                ),
                call(1, FIND, &[pointer(4), immediate(3, 4)]),
                call(2, SEEK, &[immediate(0, 4), immediate(1, 4)]),
                op(1, 3, 21, &[number(32), number(0), number(2)]),
                op(1, 4, 21, &[number(32), number(0), number(1)]),
                op(1, 5, 11, &[number(3), number(4)]),
                branch(5, 1, 2),
            ],
            vec![report(6), ret()],
            vec![ret()],
        ],
    )
}

/// Read one byte directly into a scalar that is also read as an instruction operand.
pub fn direct_read() -> String {
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32, 32]),
            array(NAME.len() + 1, 8),
        ],
        &[
            (READ, 69, "read"),
            (SEEK, 70, "seek"),
            (SET_NAME, 69, "setvirusname"),
        ],
        name_globals(0, 3, 71),
        &[ADDRESSABLE | 8, 32, 32, 1, 1, 1, 32],
        &[
            vec![
                call(1, SEEK, &[immediate(7, 4), immediate(0, 4)]),
                call(2, READ, &[number(0), immediate(1, 4)]),
                op(1, 3, 21, &[number(32), number(2), immediate(1, 4)]),
                op(
                    1,
                    4,
                    21,
                    &[number(8), number(0), immediate(u64::from(b'Q'), 1)],
                ),
                op(1, 5, 11, &[number(3), number(4)]),
                branch(5, 1, 2),
            ],
            vec![report(6), ret()],
            vec![ret()],
        ],
    )
}

/// Report when the selected PNG subsignature count is zero.
pub fn image_count(slot: u64) -> String {
    let mut globals = name_globals(0x8000, 4, 70);
    global_pointer(&mut globals, 67, 0x8000, slot * 4);
    image(
        "0|1;0:89504e470d0a1a0a;fuzzy_img#e3f302e2c0e7ec51#0",
        &[
            callable(&[32, 65, 32]),
            array(NAME.len() + 1, 8),
            array(64, 32),
        ],
        &[(SET_NAME, 69, "setvirusname")],
        globals,
        &[32, 1],
        &[
            vec![
                op(32, 0, 39, &[pointer(3)]),
                op(1, 1, 21, &[number(32), number(0), immediate(0, 4)]),
                branch(1, 1, 2),
            ],
            vec![report(0), ret()],
            vec![ret()],
        ],
    )
    .replacen("Target:0;", "Engine:150-255,Target:5;", 1)
}

/// Observe the current file size, two matches, and a zero for an unused counter.
pub fn scan_metadata() -> String {
    let mut globals = name_globals(0x8004, 6, 70);
    global_pointer(&mut globals, 67, 0x8000, 0);
    global_pointer(&mut globals, 67, 0x8000, 4);
    global_pointer(&mut globals, 67, 0x8004, 0);
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            array(NAME.len() + 1, 8),
            array(64, 32),
            array(1, 32),
        ],
        &[(SET_NAME, 69, "setvirusname")],
        globals,
        &[32, 32, 32, 1, 1, 1, 1, 1, 32],
        &[
            vec![
                op(32, 0, 39, &[pointer(3)]),
                op(32, 1, 39, &[pointer(4)]),
                op(32, 2, 39, &[pointer(5)]),
                op(1, 3, 21, &[number(32), number(0), immediate(2, 4)]),
                op(1, 4, 21, &[number(32), number(1), immediate(0, 4)]),
                op(1, 5, 21, &[number(32), number(2), immediate(24, 4)]),
                op(1, 6, 11, &[number(3), number(4)]),
                op(1, 7, 11, &[number(6), number(5)]),
                branch(7, 1, 2),
            ],
            vec![report(8), ret()],
            vec![ret()],
        ],
    )
}

/// Compare the active map while a script is matched after whitespace collapse.
pub fn normalized_script(mapped: bool) -> String {
    let mut globals = name_globals(0x8004, 4, 71);
    global_pointer(&mut globals, 67, 0x8004, 0);
    let (expected_size, first_byte) = if mapped { (14, b'r') } else { (17, b'R') };
    let program = image(
        "0;7265636569707420706164646564",
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32]),
            array(NAME.len() + 1, 8),
            array(1, 32),
        ],
        &[(SET_NAME, 69, "setvirusname"), (BYTE_AT, 70, "file_byteat")],
        globals,
        &[32, 32, 1, 1, 1, 32],
        &[
            vec![
                op(32, 0, 39, &[pointer(3)]),
                call(1, BYTE_AT, &[immediate(0, 4)]),
                op(
                    1,
                    2,
                    21,
                    &[number(32), number(0), immediate(expected_size, 4)],
                ),
                op(
                    1,
                    3,
                    21,
                    &[number(32), number(1), immediate(u64::from(first_byte), 4)],
                ),
                op(1, 4, 11, &[number(2), number(3)]),
                branch(4, 1, 2),
            ],
            vec![report(5), ret()],
            vec![ret()],
        ],
    );
    if mapped {
        program.replacen("Target:0", "Target:7", 1)
    } else {
        program
    }
}

pub fn numeric_read(radix: u64, value: u32, position: u64) -> String {
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32, 32]),
            callable(&[32, 32]),
            array(NAME.len() + 1, 8),
        ],
        &[
            (SEEK, 70, "seek"),
            (SET_NAME, 69, "setvirusname"),
            (READ_NUMBER, 71, "read_number"),
        ],
        name_globals(0, 3, 72),
        &[32, 32, 32, 1, 1, 1, 32],
        &[
            vec![
                call(0, SEEK, &[immediate(7, 4), immediate(0, 4)]),
                call(1, READ_NUMBER, &[immediate(radix, 4)]),
                call(2, SEEK, &[immediate(0, 4), immediate(1, 4)]),
                op(
                    1,
                    3,
                    21,
                    &[number(32), number(1), immediate(value.into(), 4)],
                ),
                op(1, 4, 21, &[number(32), number(2), immediate(position, 4)]),
                op(1, 5, 11, &[number(3), number(4)]),
                branch(5, 1, 2),
            ],
            vec![report(6), ret()],
            vec![ret()],
        ],
    )
}

pub fn diagnostics(debug: bool) -> String {
    let mut globals = name_globals(0, 5, 71);
    global_array(&mut globals, 72, b"note\0");
    global_pointer(&mut globals, 65, 3, 0);
    let text = [pointer(4), immediate(4, 4)];
    let printed_number = if debug { 3 } else { 0 };
    let printed_bytes = if debug { 4 } else { 0 };
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32]),
            array(NAME.len() + 1, 8),
            array(5, 8),
        ],
        &[
            (SET_NAME, 69, "setvirusname"),
            (DEBUG_STRING, 69, "debug_print_str"),
            (DEBUG_UINT, 70, "debug_print_uint"),
            (RUNTIME_ERROR, 70, "bytecode_rt_error"),
            (DEBUG_START, 69, "debug_print_str_start"),
            (DEBUG_BYTES, 69, "debug_print_str_nonl"),
        ],
        globals,
        &[32, 32, 32, 32, 32, 1, 1, 1, 32],
        &[
            vec![
                call(0, DEBUG_STRING, &text),
                call(1, DEBUG_START, &text),
                call(2, DEBUG_UINT, &[immediate(u64::from((-12i32) as u32), 4)]),
                call(3, DEBUG_BYTES, &text),
                call(4, RUNTIME_ERROR, &[immediate(9 << 8 | 2, 4)]),
                op(
                    1,
                    5,
                    21,
                    &[number(32), number(2), immediate(printed_number, 4)],
                ),
                op(
                    1,
                    6,
                    21,
                    &[number(32), number(3), immediate(printed_bytes, 4)],
                ),
                op(1, 7, 11, &[number(5), number(6)]),
                branch(7, 1, 2),
            ],
            vec![report(8), ret()],
            vec![ret()],
        ],
    )
}

/// Pass a scalar argument through a helper that calls a second function.
pub fn direct_calls() -> String {
    module(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32, 32]),
            array(NAME.len() + 1, 8),
        ],
        &[
            (READ, 69, "read"),
            (SEEK, 70, "seek"),
            (SET_NAME, 69, "setvirusname"),
        ],
        name_globals(0, 3, 71),
        &[
            Function {
                args: 0,
                slots: &[32, 32, 32, 1, 1, 1, 32],
                blocks: &[
                    vec![
                        call(0, SEEK, &[immediate(7, 4), immediate(0, 4)]),
                        call_direct(1, 2, &[immediate(5, 4)]),
                        call(2, SEEK, &[immediate(0, 4), immediate(1, 4)]),
                        op(
                            1,
                            3,
                            21,
                            &[number(32), number(1), immediate(u64::from(b'Q') + 5, 4)],
                        ),
                        op(1, 4, 21, &[number(32), number(2), immediate(8, 4)]),
                        op(1, 5, 11, &[number(3), number(4)]),
                        branch(5, 1, 2),
                    ],
                    vec![report(6), ret()],
                    vec![ret()],
                ],
            },
            Function {
                args: 1,
                slots: &[32, 32, 32],
                blocks: &[vec![
                    call_direct(1, 3, &[]),
                    op(32, 2, 1, &[number(0), number(1)]),
                    ret_local(2),
                ]],
            },
            Function {
                args: 0,
                slots: &[ADDRESSABLE | 8, 32, 8, 32],
                blocks: &[vec![
                    call(1, READ, &[number(0), immediate(1, 4)]),
                    op(8, 2, 39, &[number(0)]),
                    op(32, 3, 16, &[number(2)]),
                    ret_local(3),
                ]],
            },
        ],
    )
}

/// Compare the complete disassembly record and returned offset supplied after the receipt.
pub fn disasm_record() -> String {
    const DISASM: u64 = 8;
    let mut record = fixed(3, 1) + &number(6);
    for field in [16, 8, 8, 8, 74, 72] {
        record += &number(field);
    }
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 32, 32]),
            callable(&[32, 65, 32]),
            array(NAME.len() + 1, 8),
            array(29, 8),
            array(10, 8),
            array(3, 73),
            record,
            fixed(5, 1) + &number(75),
            callable(&[32, 76, 32]),
            array(64, 8),
        ],
        &[
            (READ, 70, "read"),
            (SEEK, 69, "seek"),
            (SET_NAME, 70, "setvirusname"),
            (DISASM, 77, "disasm_x86"),
        ],
        name_globals(0, 3, 71),
        &[
            ADDRESSABLE | 75,
            ADDRESSABLE | 78,
            ADDRESSABLE | 32,
            32,
            32,
            32,
            1,
            1,
            32,
        ],
        &[
            vec![
                call(3, SEEK, &[immediate(7, 4), immediate(0, 4)]),
                call(3, READ, &[number(2), immediate(4, 4)]),
                call(3, READ, &[number(1), immediate(64, 4)]),
                op(0, 0, 40, &[number(0), immediate(0xa5, 1), immediate(64, 8)]),
                call(4, DISASM, &[number(0), immediate(0, 4)]),
                call(5, SEEK, &[immediate(0, 4), immediate(1, 4)]),
                op(1, 6, 21, &[number(32), number(4), number(2)]),
                op(1, 7, 21, &[number(32), number(5), immediate(75, 4)]),
                op(1, 6, 11, &[number(6), number(7)]),
                op(32, 3, 43, &[number(0), number(1), immediate(64, 4)]),
                op(1, 7, 21, &[number(32), number(3), immediate(0, 4)]),
                op(1, 6, 11, &[number(6), number(7)]),
                branch(6, 1, 2),
            ],
            vec![report(8), ret()],
            vec![ret()],
        ],
    )
}

/// Convert pointers to an ordinary receipt buffer within the live entry frame.
pub fn frame_pointer_integers() -> String {
    let cast = |dest, source| op(64, dest, 50, &[number(source)]);
    let eq = |dest, lhs, rhs| op(1, dest, 21, &[number(64), number(lhs), rhs]);
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 32, 32]),
            callable(&[32, 65, 32]),
            array(NAME.len() + 1, 8),
            array(8, 8),
            fixed(5, 1) + &number(72),
        ],
        &[
            (READ, 70, "read"),
            (SEEK, 69, "seek"),
            (SET_NAME, 70, "setvirusname"),
        ],
        name_globals(0, 3, 71),
        &[
            32,
            ADDRESSABLE | 72,
            65,
            65,
            64,
            64,
            64,
            64,
            32,
            8,
            1,
            1,
            32,
        ],
        &[
            vec![
                call(0, SEEK, &[immediate(7, 4), immediate(0, 4)]),
                op(65, 2, 36, &[number(73), number(1), immediate(0, 4)]),
                call(8, READ, &[number(2), immediate(4, 4)]),
                op(65, 3, 35, &[number(65), number(2), immediate(2, 4)]),
                cast(4, 2),
                cast(5, 3),
                op(64, 6, 2, &[number(5), number(4)]),
                // The first frame has synthetic ID -1; the array follows one i32 local.
                eq(10, 4, immediate(0xffff_ffff_0000_0004, 8)),
                eq(11, 5, immediate(0xffff_ffff_0000_0006, 8)),
                op(1, 10, 11, &[number(10), number(11)]),
                eq(11, 6, immediate(2, 8)),
                op(1, 10, 11, &[number(10), number(11)]),
                cast(7, 3),
                eq(11, 5, number(7)),
                op(1, 10, 11, &[number(10), number(11)]),
                op(1, 11, 21, &[number(32), number(8), immediate(4, 4)]),
                op(1, 10, 11, &[number(10), number(11)]),
                // Read through the original live pointer, not an integer-derived address.
                op(8, 9, 39, &[number(3)]),
                op(
                    1,
                    11,
                    21,
                    &[number(8), number(9), immediate(u64::from(b'N'), 1)],
                ),
                op(1, 10, 11, &[number(10), number(11)]),
                branch(10, 1, 2),
            ],
            vec![report(12), ret()],
            vec![ret()],
        ],
    )
}

/// Preserve live receipt pointers across direct and nested helper calls.
pub fn live_frame_pointer_calls(nested: bool) -> String {
    let cast = |dest, source| op(64, dest, 50, &[number(source)]);
    let eq = |dest, lhs, rhs| op(1, dest, 21, &[number(64), number(lhs), rhs]);
    let and = |dest, rhs| op(1, dest, 11, &[number(dest), number(rhs)]);
    let ptr = |dest, source| op(65, dest, 36, &[number(73), number(source), immediate(2, 4)]);
    let flag = |dest, source| op(1, dest, 21, &[number(32), number(source), immediate(1, 4)]);
    let byte_eq = |dest, source, byte: u8| {
        op(
            1,
            dest,
            21,
            &[number(8), number(source), immediate(u64::from(byte), 1)],
        )
    };
    let entry = [
        vec![
            call(0, SEEK, &[immediate(7, 4), immediate(0, 4)]),
            op(65, 2, 36, &[number(73), number(1), immediate(0, 4)]),
            call(0, READ, &[number(2), immediate(4, 4)]),
            ptr(3, 1),
            cast(4, 3),
            call_direct(5, 2, &[number(3)]),
            cast(7, 3),
            ptr(6, 1),
            cast(8, 6),
            eq(9, 4, immediate(0xffff_ffff_0000_0006, 8)),
            eq(10, 7, number(4)),
            and(9, 10),
            eq(
                10,
                8,
                immediate(
                    if nested {
                        0xffff_fffb_0000_0006
                    } else {
                        0xffff_fffd_0000_0006
                    },
                    8,
                ),
            ),
            and(9, 10),
            flag(10, 5),
            and(9, 10),
            op(8, 12, 39, &[number(6)]),
            byte_eq(10, 12, b'N'),
            and(9, 10),
            branch(9, 1, 2),
        ],
        vec![report(11), ret()],
        vec![ret()],
    ];
    let mut child = vec![
        op(
            0,
            0,
            40,
            &[number(1), immediate(u64::from(b'L'), 1), immediate(8, 8)],
        ),
        cast(3, 0),
        ptr(2, 1),
        cast(4, 2),
        eq(6, 3, immediate(0xffff_ffff_0000_0006, 8)),
        eq(7, 4, immediate(0xffff_fffe_0000_000a, 8)),
        and(6, 7),
        op(8, 5, 39, &[number(0)]),
        byte_eq(7, 5, b'N'),
        and(6, 7),
    ];
    if nested {
        child.extend([
            call_direct(12, 3, &[number(0), number(2)]),
            flag(7, 12),
            and(6, 7),
            cast(10, 2),
            eq(7, 10, number(4)),
            and(6, 7),
            ptr(9, 1),
            cast(11, 9),
            eq(7, 11, immediate(0xffff_fffc_0000_000a, 8)),
            and(6, 7),
            op(8, 5, 39, &[number(9)]),
            byte_eq(7, 5, b'L'),
            and(6, 7),
        ]);
    }
    child.extend([op(32, 8, 16, &[number(6)]), ret_local(8)]);
    let child = [child];
    let grandchild = [vec![
        cast(2, 0),
        cast(3, 1),
        eq(4, 2, immediate(0xffff_ffff_0000_0006, 8)),
        eq(5, 3, immediate(0xffff_fffe_0000_000a, 8)),
        and(4, 5),
        op(8, 6, 39, &[number(0)]),
        byte_eq(5, 6, b'N'),
        and(4, 5),
        op(8, 6, 39, &[number(1)]),
        byte_eq(5, 6, b'L'),
        and(4, 5),
        op(32, 7, 16, &[number(4)]),
        ret_local(7),
    ]];
    let mut functions = vec![
        Function {
            args: 0,
            slots: &[
                32,
                ADDRESSABLE | 72,
                65,
                65,
                64,
                32,
                65,
                64,
                64,
                1,
                1,
                32,
                8,
            ],
            blocks: &entry,
        },
        Function {
            args: 1,
            slots: &[
                65,
                ADDRESSABLE | 72,
                65,
                64,
                64,
                8,
                1,
                1,
                32,
                65,
                64,
                64,
                32,
            ],
            blocks: &child,
        },
    ];
    if nested {
        functions.push(Function {
            args: 2,
            slots: &[65, 65, 64, 64, 1, 1, 8, 32],
            blocks: &grandchild,
        });
    }
    module(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 32, 32]),
            callable(&[32, 65, 32]),
            array(NAME.len() + 1, 8),
            array(8, 8),
            fixed(5, 1) + &number(72),
        ],
        &[
            (READ, 70, "read"),
            (SEEK, 69, "seek"),
            (SET_NAME, 70, "setvirusname"),
        ],
        name_globals(0, 3, 71),
        &functions,
    )
}

/// Store and read the four ordinary integer fields of a local receipt record.
pub fn receipt_record(packed: bool) -> String {
    let mut globals = name_globals(0, 5, 71);
    let mut expected = vec![b'P'];
    expected.extend_from_slice(&42u16.to_le_bytes());
    expected.extend_from_slice(&2026u32.to_le_bytes());
    expected.extend_from_slice(&123456789u64.to_le_bytes());
    global_array(&mut globals, 74, &expected);
    global_pointer(&mut globals, 65, 3, 0);
    let field = |ty, dest, index| op(ty, dest, 36, &[number(73), number(1), immediate(index, 4)]);
    let eq = |width, dest, lhs, value| {
        op(
            1,
            dest,
            21,
            &[number(width), number(lhs), immediate(value, width / 8)],
        )
    };
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32]),
            array(NAME.len() + 1, 8),
            fixed(if packed { 2 } else { 3 }, 1)
                + &number(4)
                + &number(8)
                + &number(16)
                + &number(32)
                + &number(64),
            fixed(5, 1) + &number(72),
            array(expected.len(), 8),
        ],
        &[(SET_NAME, 69, "setvirusname"), (BYTE_AT, 70, "file_byteat")],
        globals,
        &[
            32,
            ADDRESSABLE | 72,
            65,
            66,
            67,
            68,
            8,
            8,
            16,
            32,
            64,
            32,
            64,
            1,
            1,
            32,
        ],
        &[
            vec![
                call(0, BYTE_AT, &[immediate(7, 4)]),
                op(8, 6, 14, &[number(0)]),
                field(65, 2, 0),
                field(66, 3, 1),
                field(67, 4, 2),
                field(68, 5, 3),
                op(8, 0, 38, &[number(6), number(2)]),
                op(16, 0, 38, &[immediate(42, 2), number(3)]),
                op(32, 0, 38, &[immediate(2026, 4), number(4)]),
                op(64, 0, 38, &[immediate(123456789, 8), number(5)]),
                op(8, 7, 39, &[number(2)]),
                op(16, 8, 39, &[number(3)]),
                op(32, 9, 39, &[number(4)]),
                op(64, 10, 39, &[number(5)]),
                eq(8, 13, 7, u64::from(b'P')),
                eq(16, 14, 8, 42),
                op(1, 13, 11, &[number(13), number(14)]),
                eq(32, 14, 9, 2026),
                op(1, 13, 11, &[number(13), number(14)]),
                eq(64, 14, 10, 123456789),
                op(1, 13, 11, &[number(13), number(14)]),
                // The initialized record occupies the sum of its field sizes.
                op(
                    32,
                    11,
                    43,
                    &[number(1), pointer(4), immediate(expected.len() as u64, 4)],
                ),
                eq(32, 14, 11, 0),
                op(1, 13, 11, &[number(13), number(14)]),
                // Pinned stock aligns both structure kinds to eight in the frame.
                op(64, 12, 50, &[number(2)]),
                eq(64, 14, 12, 0xffff_ffff_0000_0008),
                op(1, 13, 11, &[number(13), number(14)]),
                branch(13, 1, 2),
            ],
            vec![report(15), ret()],
            vec![ret()],
        ],
    )
}

/// Write and read the scalar fields of a nested receipt record.
pub fn nested_receipt_record(packed: bool) -> String {
    let record = |packed, fields: &[u64]| {
        fixed(if packed { 2 } else { 3 }, 1)
            + &number(fields.len() as u64)
            + &fields.iter().map(|&ty| number(ty)).collect::<String>()
    };
    let field = |ty, dest, parent_ty, parent, index| {
        op(
            ty,
            dest,
            36,
            &[number(parent_ty), number(parent), immediate(index, 4)],
        )
    };
    let eq = |width, dest, lhs, value| {
        op(
            1,
            dest,
            21,
            &[number(width), number(lhs), immediate(value, width / 8)],
        )
    };
    let mut expected = vec![b'P'];
    expected.extend_from_slice(&42u16.to_le_bytes());
    expected.extend_from_slice(&123456789u64.to_le_bytes());
    expected.extend_from_slice(&25u16.to_le_bytes());
    expected.push(b'L');
    expected.extend_from_slice(&2026u32.to_le_bytes());
    let mut globals = name_globals(0, 5, 71);
    global_array(&mut globals, 78, &expected);
    global_pointer(&mut globals, 65, 3, 0);
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32]),
            array(NAME.len() + 1, 8),
            record(packed, &[64, 16]),
            record(!packed, &[16, 72, 8]),
            record(packed, &[8, 73, 32]),
            fixed(5, 1) + &number(74),
            fixed(5, 1) + &number(73),
            fixed(5, 1) + &number(72),
            array(expected.len(), 8),
        ],
        &[(SET_NAME, 69, "setvirusname"), (BYTE_AT, 70, "file_byteat")],
        globals,
        &[
            32,
            ADDRESSABLE | 74,
            65,
            76,
            77,
            66,
            68,
            66,
            65,
            67,
            8,
            8,
            16,
            64,
            16,
            8,
            32,
            32,
            1,
            1,
            32,
        ],
        &[
            vec![
                call(0, BYTE_AT, &[immediate(7, 4)]),
                op(8, 10, 14, &[number(0)]),
                field(65, 2, 75, 1, 0),
                field(76, 3, 75, 1, 1),
                field(77, 4, 76, 3, 1),
                field(66, 5, 76, 3, 0),
                field(68, 6, 77, 4, 0),
                field(66, 7, 77, 4, 1),
                field(65, 8, 76, 3, 2),
                field(67, 9, 75, 1, 2),
                op(8, 0, 38, &[number(10), number(2)]),
                op(16, 0, 38, &[immediate(42, 2), number(5)]),
                op(64, 0, 38, &[immediate(123456789, 8), number(6)]),
                op(16, 0, 38, &[immediate(25, 2), number(7)]),
                op(8, 0, 38, &[immediate(u64::from(b'L'), 1), number(8)]),
                op(32, 0, 38, &[immediate(2026, 4), number(9)]),
                op(8, 11, 39, &[number(2)]),
                op(16, 12, 39, &[number(5)]),
                op(64, 13, 39, &[number(6)]),
                op(16, 14, 39, &[number(7)]),
                op(8, 15, 39, &[number(8)]),
                op(32, 16, 39, &[number(9)]),
                eq(8, 18, 11, u64::from(b'P')),
                eq(16, 19, 12, 42),
                op(1, 18, 11, &[number(18), number(19)]),
                eq(64, 19, 13, 123456789),
                op(1, 18, 11, &[number(18), number(19)]),
                eq(16, 19, 14, 25),
                op(1, 18, 11, &[number(18), number(19)]),
                eq(8, 19, 15, u64::from(b'L')),
                op(1, 18, 11, &[number(18), number(19)]),
                eq(32, 19, 16, 2026),
                op(1, 18, 11, &[number(18), number(19)]),
                op(
                    32,
                    17,
                    43,
                    &[number(1), pointer(4), immediate(expected.len() as u64, 4)],
                ),
                eq(32, 19, 17, 0),
                op(1, 18, 11, &[number(18), number(19)]),
                branch(18, 1, 2),
            ],
            vec![report(20), ret()],
            vec![ret()],
        ],
    )
}

/// Store and load three ordinary scalar-array elements in a local receipt.
pub fn receipt_scalar_array(width: u64) -> String {
    let element_ptr = match width {
        16 => 66,
        32 => 67,
        64 => 68,
        _ => unreachable!("fixture width"),
    };
    let stride = width / 8;
    let values = [42u64, 2026, (1u64 << (width - 2)) | 0x1234];
    let expected = values
        .iter()
        .flat_map(|v| v.to_le_bytes()[..stride as usize].to_vec())
        .collect::<Vec<_>>();
    let mut globals = name_globals(0, 5, 71);
    global_array(&mut globals, 76, &expected);
    global_pointer(&mut globals, 65, 3, 0);
    let field = |dest, index| {
        op(
            element_ptr,
            dest,
            36,
            &[number(75), number(2), immediate(index * stride, 4)],
        )
    };
    let eq = |ty, dest, local, value| {
        op(
            1,
            dest,
            21,
            &[number(ty), number(local), immediate(value, ty / 8)],
        )
    };
    let and = || op(1, 20, 11, &[number(20), number(21)]);
    // An i64 local occupies eight bytes; a one-byte anchor precedes the array.
    let anchor_delta = 9usize.next_multiple_of(stride as usize) as u64 + stride * 3 - 8;
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32]),
            array(NAME.len() + 1, 8),
            array(1, 8),
            array(3, width),
            fixed(5, 1) + &number(72),
            fixed(5, 1) + &number(73),
            array(expected.len(), 8),
        ],
        &[(SET_NAME, 69, "setvirusname"), (BYTE_AT, 70, "file_byteat")],
        globals,
        &[
            64,
            ADDRESSABLE | 72,
            ADDRESSABLE | 73,
            ADDRESSABLE | 72,
            32,
            65,
            65,
            element_ptr,
            element_ptr,
            element_ptr,
            element_ptr,
            32,
            64,
            64,
            64,
            width,
            width,
            width,
            width,
            32,
            1,
            1,
            32,
            32,
        ],
        &[
            vec![
                op(64, 0, 1, &[immediate(987654321, 8), immediate(0, 8)]),
                op(32, 4, 1, &[immediate(444, 4), immediate(0, 4)]),
                op(65, 5, 36, &[number(74), number(1), immediate(0, 4)]),
                op(65, 6, 36, &[number(74), number(3), immediate(0, 4)]),
                op(8, 0, 38, &[immediate(u64::from(b'L'), 1), number(5)]),
                op(8, 0, 38, &[immediate(u64::from(b'R'), 1), number(6)]),
                field(7, 0),
                field(8, 1),
                field(9, 2),
                op(32, 11, 1, &[immediate(stride, 4), immediate(stride, 4)]),
                op(element_ptr, 10, 36, &[number(75), number(2), number(11)]),
                op(width, 0, 38, &[immediate(values[0], stride), number(7)]),
                op(width, 0, 38, &[immediate(values[1], stride), number(8)]),
                op(width, 0, 38, &[immediate(values[2], stride), number(9)]),
                op(width, 15, 39, &[number(7)]),
                op(width, 16, 39, &[number(8)]),
                op(width, 17, 39, &[number(9)]),
                op(width, 18, 39, &[number(10)]),
                call(19, BYTE_AT, &[immediate(7, 4)]),
                eq(32, 20, 19, u64::from(b'P')),
                eq(width, 21, 15, values[0]),
                and(),
                eq(width, 21, 16, values[1]),
                and(),
                eq(width, 21, 17, values[2]),
                and(),
                eq(width, 21, 18, values[2]),
                and(),
                op(
                    32,
                    23,
                    43,
                    &[number(2), pointer(4), immediate(expected.len() as u64, 4)],
                ),
                eq(32, 21, 23, 0),
                and(),
                // Compare relative synthetic anchor offsets, never native addresses.
                op(64, 12, 50, &[number(5)]),
                op(64, 13, 50, &[number(6)]),
                op(64, 14, 2, &[number(13), number(12)]),
                eq(64, 21, 14, anchor_delta),
                and(),
                eq(64, 21, 0, 987654321),
                and(),
                eq(32, 21, 4, 444),
                and(),
                branch(20, 1, 2),
            ],
            vec![report(22), ret()],
            vec![ret()],
        ],
    )
}

/// Update ordinary scalar receipt fields through exact typed helper arguments.
pub fn typed_receipt_helpers(nested: bool) -> String {
    let record = |fields: &[u64]| {
        fixed(3, 1)
            + &number(fields.len() as u64)
            + &fields.iter().map(|&ty| number(ty)).collect::<String>()
    };
    let field = |ty, dest, parent_ty, parent, index| {
        op(
            ty,
            dest,
            36,
            &[number(parent_ty), number(parent), immediate(index, 4)],
        )
    };
    let eq = |width, dest, local, value| {
        op(
            1,
            dest,
            21,
            &[number(width), number(local), immediate(value, width / 8)],
        )
    };
    let and = |dest, rhs| op(1, dest, 11, &[number(dest), number(rhs)]);
    let widths = [16, 32, 64];
    let initial = [42, 2026, 0x1234_5678_9abc];
    let mut entry = vec![
        call(0, BYTE_AT, &[immediate(7, 4)]),
        op(8, 9, 14, &[number(0)]),
        field(65, 2, 75, 1, 0),
        field(76, 3, 75, 1, 1),
        field(77, 4, 76, 3, 1),
        field(66, 5, 76, 3, 0),
        field(67, 6, 77, 4, 0),
        field(68, 7, 77, 4, 1),
        field(65, 8, 75, 1, 2),
        op(8, 0, 38, &[number(9), number(2)]),
        op(8, 0, 38, &[immediate(u64::from(b'L'), 1), number(8)]),
    ];
    for (i, (&width, &value)) in widths.iter().zip(&initial).enumerate() {
        entry.push(op(
            width,
            0,
            38,
            &[immediate(value, width / 8), number(5 + i as u64)],
        ));
    }
    entry.push(call_direct(
        10,
        2,
        &[number(5), number(6), number(7), number(3)],
    ));
    entry.push(eq(32, 16, 10, 1));
    for (i, (&width, &value)) in widths.iter().zip(&initial).enumerate() {
        entry.push(op(width, 11 + i as u64, 39, &[number(5 + i as u64)]));
        entry.push(eq(
            width,
            17,
            11 + i as u64,
            value + if nested { 2 } else { 1 },
        ));
        entry.push(and(16, 17));
    }
    entry.extend([
        op(8, 14, 39, &[number(2)]),
        eq(8, 17, 14, u64::from(b'P')),
        and(16, 17),
        op(8, 15, 39, &[number(8)]),
        eq(8, 17, 15, u64::from(b'L')),
        and(16, 17),
        branch(16, 1, 2),
    ]);
    let entry = [entry, vec![report(18), ret()], vec![ret()]];

    let helper = |stage: u64, forward: bool| {
        let mut ops = vec![
            field(66, 4, 76, 3, 0),
            field(77, 5, 76, 3, 1),
            field(67, 6, 77, 5, 0),
            field(68, 7, 77, 5, 1),
            op(32, 13, 1, &[immediate(0, 4), immediate(0, 4)]),
            eq(32, 11, 13, 0),
        ];
        // Read the record fields, write through the scalar arguments, then
        // read the record fields again to check the shared caller storage.
        for (i, (&width, &value)) in widths.iter().zip(&initial).enumerate() {
            let i = i as u64;
            let derived = [4, 6, 7][i as usize];
            ops.extend([
                op(width, 8 + i, 39, &[number(derived)]),
                eq(width, 12, 8 + i, value + stage),
                and(11, 12),
                op(
                    width,
                    0,
                    38,
                    &[immediate(value + stage + 1, width / 8), number(i)],
                ),
                op(width, 8 + i, 39, &[number(derived)]),
                eq(width, 12, 8 + i, value + stage + 1),
                and(11, 12),
            ]);
        }
        if stage == 0 {
            // Exercise typed argument registers in a frame with local storage.
            ops.extend([
                op(
                    0,
                    0,
                    40,
                    &[number(15), immediate(u64::from(b'L'), 1), immediate(1, 8)],
                ),
                op(8, 16, 39, &[number(15)]),
                eq(8, 12, 16, u64::from(b'L')),
                and(11, 12),
            ]);
        }
        if forward {
            ops.extend([
                call_direct(13, 3, &[number(0), number(1), number(2), number(3)]),
                eq(32, 12, 13, 1),
                and(11, 12),
            ]);
        }
        ops.extend([op(32, 14, 16, &[number(11)]), ret_local(14)]);
        [ops]
    };
    let child = helper(0, nested);
    let grandchild = helper(1, false);
    let mut functions = vec![
        Function {
            args: 0,
            slots: &[
                32,
                ADDRESSABLE | 74,
                65,
                76,
                77,
                66,
                67,
                68,
                65,
                8,
                32,
                16,
                32,
                64,
                8,
                8,
                1,
                1,
                32,
            ],
            blocks: &entry,
        },
        Function {
            args: 4,
            slots: &[
                66,
                67,
                68,
                76,
                66,
                77,
                67,
                68,
                16,
                32,
                64,
                1,
                1,
                32,
                32,
                ADDRESSABLE | 8,
                8,
            ],
            blocks: &child,
        },
    ];
    if nested {
        functions.push(Function {
            args: 4,
            slots: &[66, 67, 68, 76, 66, 77, 67, 68, 16, 32, 64, 1, 1, 32, 32],
            blocks: &grandchild,
        });
    }
    module(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32]),
            array(NAME.len() + 1, 8),
            record(&[32, 64]),
            record(&[16, 72]),
            record(&[8, 73, 8]),
            fixed(5, 1) + &number(74),
            fixed(5, 1) + &number(73),
            fixed(5, 1) + &number(72),
        ],
        &[(SET_NAME, 69, "setvirusname"), (BYTE_AT, 70, "file_byteat")],
        name_globals(0, 3, 71),
        &functions,
    )
}

pub fn heap_pointer_integers() -> String {
    let cast = |dest, src| op(64, dest, 50, &[number(src)]);
    let eq = |dest, lhs, rhs| op(1, dest, 21, &[number(64), number(lhs), rhs]);
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32]),
            callable(&[65, 32]),
            array(NAME.len() + 1, 8),
        ],
        &[
            (SET_NAME, 69, "setvirusname"),
            (BYTE_AT, 70, "file_byteat"),
            (ALLOCATE, 71, "malloc"),
        ],
        name_globals(0, 3, 72),
        &[65, 65, 64, 64, 64, 64, 64, 32, 64, 1, 1, 65, 64, 32],
        &[
            vec![
                call_with_type(65, 0, ALLOCATE, &[immediate(12, 4)]),
                op(65, 1, 35, &[number(65), number(0), immediate(4, 4)]),
                cast(2, 0),
                cast(3, 1),
                op(64, 4, 2, &[number(3), number(2)]),
                // Each pointer has an object ID in its high 32 bits.
                eq(9, 2, immediate(8 << 32, 8)),
                cast(5, 1),
                eq(10, 3, number(5)),
                op(1, 9, 11, &[number(9), number(10)]),
                // The first subtraction wraps before the base address cancels.
                op(64, 5, 2, &[immediate(4, 8), number(3)]),
                op(64, 6, 1, &[number(5), number(2)]),
                eq(10, 6, immediate(0, 8)),
                op(1, 9, 11, &[number(9), number(10)]),
                call_with_type(65, 11, ALLOCATE, &[immediate(0, 4)]),
                cast(12, 11),
                eq(10, 12, immediate(0, 8)),
                op(1, 9, 11, &[number(9), number(10)]),
                call_with_type(65, 11, ALLOCATE, &[immediate(8, 4)]),
                cast(12, 11),
                eq(10, 12, immediate(9 << 32, 8)),
                op(1, 9, 11, &[number(9), number(10)]),
                call(7, BYTE_AT, &[immediate(7, 4)]),
                op(64, 8, 16, &[number(7)]),
                eq(10, 4, number(8)),
                op(1, 9, 11, &[number(9), number(10)]),
                branch(9, 1, 2),
            ],
            vec![report(13), ret()],
            vec![ret()],
        ],
    )
}

pub fn module_pointer_cell(expected_offset: u64, expected_byte: u8) -> String {
    let mut globals = name_globals(0, 8, 71);
    // Stock lays out "pen" at 32. Its aligned pointer and an i16 precede "pad" at 50.
    global_array(&mut globals, 72, b"pen");
    global_pointer(&mut globals, 65, 3, 1);
    globals += &(number(16) + &immediate(0, 0) + "`");
    global_array(&mut globals, 72, b"pad");
    global_pointer(&mut globals, 65, 6, 1);
    let copy = |source, dest| op(65, 0, 34, &[source, number(dest)]);
    let jump = |block| format!("T{}{}", fixed(18, 2), number(block));
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32]),
            array(NAME.len() + 1, 8),
            array(3, 8),
        ],
        &[(SET_NAME, 69, "setvirusname"), (BYTE_AT, 70, "file_byteat")],
        globals,
        &[8, ADDRESSABLE | 65, 65, 65, 64, 32, 1, 1],
        &[
            vec![
                call(5, BYTE_AT, &[immediate(7, 4)]),
                op(
                    1,
                    6,
                    21,
                    &[number(32), number(5), immediate(u64::from(b'P'), 4)],
                ),
                branch(6, 1, 2),
            ],
            vec![copy(pointer(4), 1), jump(3)],
            vec![copy(pointer(7), 1), jump(3)],
            vec![
                copy(number(1), 2),
                op(65, 3, 35, &[number(65), number(2), immediate(1, 4)]),
                op(64, 4, 50, &[number(3)]),
                op(
                    1,
                    6,
                    21,
                    &[
                        number(64),
                        number(4),
                        immediate((7 << 32) | expected_offset, 8),
                    ],
                ),
                op(8, 0, 39, &[number(3)]),
                op(
                    1,
                    7,
                    21,
                    &[number(8), number(0), immediate(u64::from(expected_byte), 1)],
                ),
                op(1, 6, 11, &[number(6), number(7)]),
                branch(6, 4, 5),
            ],
            vec![report(5), ret()],
            vec![ret()],
        ],
    )
}

pub fn zero_offset_pointer(source_at_zero: bool) -> String {
    let mut globals = format!("G{}{}{}@`", number(0), number(5), number(0));
    let (source, expected) = if source_at_zero {
        global_pointer(&mut globals, 65, 3, 0);
        global_pointer(&mut globals, 65, 4, 0);
        global_array(&mut globals, 71, b"pen");
        (1, 0)
    } else {
        global_array(&mut globals, 71, b"pen");
        global_pointer(&mut globals, 65, 4, 0);
        global_pointer(&mut globals, 65, 1, 0);
        (3, 7 << 32)
    };
    global_array(&mut globals, 70, &[NAME.as_bytes(), &[0]].concat());
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            array(NAME.len() + 1, 8),
            array(3, 8),
        ],
        &[(SET_NAME, 69, "setvirusname")],
        globals,
        &[ADDRESSABLE | 65, 65, 64, 1, 32],
        &[
            vec![
                op(65, 0, 34, &[pointer(source), number(0)]),
                op(65, 0, 34, &[number(0), number(1)]),
                op(64, 2, 50, &[number(1)]),
                op(1, 3, 21, &[number(64), number(2), immediate(expected, 8)]),
                branch(3, 1, 2),
            ],
            vec![report(4), ret()],
            vec![ret()],
        ],
    )
}

pub fn direct_global_pointer(source_at_zero: bool, set_name: bool) -> String {
    let mut globals = format!("G{}{}{}@`", number(0), number(4), number(0));
    let name = [NAME.as_bytes(), &[0]].concat();
    let source = if source_at_zero {
        global_pointer(&mut globals, 65, 3, 0);
        global_pointer(&mut globals, 65, 3, 0);
        global_array(&mut globals, 70, &name);
        1
    } else {
        global_array(&mut globals, 70, &name);
        global_pointer(&mut globals, 65, 1, 0);
        global_pointer(&mut globals, 65, 1, 0);
        3
    };
    let operation = if set_name {
        call(
            1,
            SET_NAME,
            &[pointer(source), immediate(NAME.len() as u64, 4)],
        )
    } else {
        op(8, 0, 39, &[pointer(source)])
    };
    image(
        RECEIPT_TRIGGER,
        &[callable(&[32, 65, 32]), array(name.len(), 8)],
        &[(SET_NAME, 69, "setvirusname")],
        globals,
        &[8, 32],
        &[vec![operation, report(1), ret()]],
    )
}

pub fn heap_search() -> String {
    let mut globals = name_globals(0, 5, 73);
    global_array(&mut globals, 74, b"!AY");
    global_pointer(&mut globals, 65, 3, 0);
    module(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            callable(&[32, 32, 32]),
            callable(&[65, 32]),
            callable(&[32, 65, 32, 65, 32]),
            array(NAME.len() + 1, 8),
            array(3, 8),
        ],
        &[
            (READ, 69, "read"),
            (SEEK, 70, "seek"),
            (SET_NAME, 69, "setvirusname"),
            (ALLOCATE, 71, "malloc"),
            (MEMORY_SEARCH, 72, "memstr"),
        ],
        globals,
        &[
            Function {
                args: 0,
                slots: &[32, 65, 32, 32, 32, 1, 32],
                blocks: &[
                    vec![
                        call(0, SEEK, &[immediate(7, 4), immediate(0, 4)]),
                        call_with_type(65, 1, ALLOCATE, &[immediate(8, 4)]),
                        call(2, READ, &[number(1), immediate(4, 4)]),
                        op(1, 5, 21, &[number(32), number(2), immediate(4, 4)]),
                        branch(5, 1, 3),
                    ],
                    vec![
                        call_direct(3, 2, &[number(1)]),
                        call(
                            4,
                            MEMORY_SEARCH,
                            &[number(1), immediate(4, 4), pointer(4), immediate(3, 4)],
                        ),
                        op(1, 5, 21, &[number(32), number(4), immediate(1, 4)]),
                        branch(5, 2, 3),
                    ],
                    vec![report(6), ret()],
                    vec![ret()],
                ],
            },
            Function {
                args: 1,
                slots: &[65, 65],
                blocks: &[vec![
                    op(65, 1, 35, &[number(65), number(0), immediate(1, 4)]),
                    op(8, 0, 38, &[immediate(u64::from(b'!'), 1), number(1)]),
                    ret(),
                ]],
            },
        ],
    )
}

pub fn no_pe_entry() -> String {
    let mut globals = name_globals(0x8003, 4, 70);
    global_pointer(&mut globals, 67, 0x8003, 4);
    image(
        "0;*:72656365697074",
        &[callable(&[32, 65, 32]), array(NAME.len() + 1, 8)],
        &[(SET_NAME, 69, "setvirusname")],
        globals,
        &[32, 1, 32],
        &[
            vec![
                op(32, 0, 39, &[pointer(3)]),
                op(1, 1, 21, &[number(32), number(0), immediate(0, 4)]),
                branch(1, 1, 2),
            ],
            vec![report(2), ret()],
            vec![ret()],
        ],
    )
}

pub fn pe_metadata(target: u8) -> String {
    let mut globals = name_globals(0x8003, 5, 75);
    global_pointer(&mut globals, 66, 0x8003, 8);
    global_pointer(&mut globals, 67, 0x8003, 4);
    let mut comparisons = vec![
        call(1, PE_SECTION, &[number(0), immediate(0, 4)]),
        call(2, PE_SECTION, &[number(0), immediate(1, 4)]),
        call(7, PE_RAW_OFFSET, &[immediate(0x1020, 4)]),
        call(8, PE_RAW_OFFSET, &[immediate(0x1200, 4)]),
        call(9, PE_RAW_OFFSET, &[immediate(128, 4)]),
        op(16, 18, 39, &[pointer(3)]),
        op(32, 19, 39, &[pointer(4)]),
    ];
    for (bit, register, bits, expect) in [
        (10, 1, 32, 0),
        (11, 2, 32, u64::from(u32::MAX)),
        (14, 7, 32, 544),
        (15, 8, 32, u64::from(u32::MAX)),
        (16, 9, 32, 128),
        (20, 18, 16, 1),
        (21, 19, 32, 0),
    ] {
        comparisons.push(op(
            1,
            bit,
            21,
            &[number(bits), number(register), immediate(expect, bits / 8)],
        ));
        if bit > 10 {
            comparisons.push(op(1, 10, 11, &[number(10), number(bit)]));
        }
    }
    for (index, field) in [4096, 4096, 512, 512, 0x40000040, 4096, 512, 512, 512]
        .into_iter()
        .enumerate()
    {
        comparisons.extend([
            op(
                65,
                3,
                36,
                &[number(74), number(0), immediate((index * 4) as u64, 4)],
            ),
            op(32, 4, 39, &[number(3)]),
            op(1, 11, 21, &[number(32), number(4), immediate(field, 4)]),
            op(1, 10, 11, &[number(10), number(11)]),
        ]);
    }
    comparisons.push(branch(10, 1, 2));
    image(
        "0;544:72656365697074",
        &[
            callable(&[32, 65, 32]),
            fixed(3, 1) + &number(9) + &number(32).repeat(9),
            fixed(5, 1) + &number(70),
            callable(&[32, 71, 32]),
            array(36, 8),
            fixed(5, 1) + &number(73),
            array(NAME.len() + 1, 8),
            callable(&[32, 32]),
        ],
        &[
            (SET_NAME, 69, "setvirusname"),
            (PE_RAW_OFFSET, 76, "pe_rawaddr"),
            (PE_SECTION, 72, "get_pe_section"),
        ],
        globals,
        &[
            ADDRESSABLE | 73,
            32,
            32,
            65,
            32,
            65,
            32,
            32,
            32,
            32,
            1,
            1,
            1,
            1,
            1,
            1,
            1,
            32,
            16,
            32,
            1,
            1,
        ],
        &[comparisons, vec![report(17), ret()], vec![ret()]],
    )
    .replacen("Target:0;", &format!("Target:{target};"), 1)
}

pub fn environment(len: u32, offset: u32, expected: u8, overwrite: bool) -> String {
    let mut probe = vec![
        op(
            0,
            0,
            40,
            &[number(0), immediate(0xa5, 1), immediate(496, 8)],
        ),
        op(65, 7, 36, &[number(76), number(0), immediate(0, 4)]),
        call(1, 72, &[number(7), immediate(u64::from(len), 4)]),
        op(
            65,
            2,
            35,
            &[number(65), number(7), immediate(u64::from(offset), 4)],
        ),
    ];
    if overwrite {
        probe.push(op(8, 0, 38, &[immediate(0x37, 1), number(2)]));
    }
    let result = if len > 492 { u32::MAX } else { 0 };
    probe.extend([
        op(8, 3, 39, &[number(2)]),
        op(
            1,
            4,
            21,
            &[number(32), number(1), immediate(u64::from(result), 4)],
        ),
        op(
            1,
            5,
            21,
            &[number(8), number(3), immediate(u64::from(expected), 1)],
        ),
        op(1, 4, 11, &[number(4), number(5)]),
        branch(4, 1, 2),
    ]);
    environment_image(probe, &[])
}

pub fn environment_diagnostics(debug: bool) -> String {
    // Byte zero is the known terminator. The next byte belongs to the environment.
    let mut probe = vec![
        op(65, 7, 36, &[number(76), number(0), immediate(0, 4)]),
        call(1, 72, &[number(7), immediate(492, 4)]),
        op(8, 0, 38, &[immediate(0, 1), number(7)]),
    ];
    let mut calls = vec![
        (DEBUG_STRING, 2, 0),
        (DEBUG_START, 2, 0),
        (DEBUG_STRING, 0, 0),
        (DEBUG_START, 0, u32::MAX),
        (DEBUG_BYTES, 0, u32::MAX),
    ];
    if !debug {
        calls.push((DEBUG_BYTES, 2, 0));
    }
    for (i, (id, len, result)) in calls.into_iter().enumerate() {
        probe.push(call(1, id, &[number(7), immediate(len, 4)]));
        probe.push(op(
            1,
            if i == 0 { 4 } else { 5 },
            21,
            &[number(32), number(1), immediate(u64::from(result), 4)],
        ));
        if i != 0 {
            probe.push(op(1, 4, 11, &[number(4), number(5)]));
        }
    }
    probe.push(branch(4, 1, 2));
    environment_image(
        probe,
        &[
            (DEBUG_STRING, 69, "debug_print_str"),
            (DEBUG_START, 69, "debug_print_str_start"),
            (DEBUG_BYTES, 69, "debug_print_str_nonl"),
        ],
    )
}

fn environment_image(probe: Vec<String>, diagnostics: &[(u64, u64, &str)]) -> String {
    let mut record = fixed(3, 1) + &number(23);
    for field in [32; 7].into_iter().chain([71; 7]).chain([8; 9]) {
        record += &number(field);
    }
    let mut apis = vec![(SET_NAME, 69, "setvirusname")];
    apis.extend_from_slice(diagnostics);
    apis.push((72, 74, "get_environment"));
    image(
        RECEIPT_TRIGGER,
        &[
            callable(&[32, 65, 32]),
            array(NAME.len() + 1, 8),
            array(65, 8),
            record,
            fixed(5, 1) + &number(72),
            callable(&[32, 73, 32]),
            array(496, 8),
            fixed(5, 1) + &number(75),
        ],
        &apis,
        name_globals(0, 3, 70),
        &[ADDRESSABLE | 75, 32, 65, 8, 1, 1, 32, 65],
        &[probe, vec![report(6), ret()], vec![ret()]],
    )
}
// Pack the current phase and flags into one tagged decimal debug record.
pub fn pdf_phase_mask() -> String {
    program(
        258,
        "Local.Receipt.PdfPhaseMask",
        &[callable(&[32, 32]), callable(&[32])],
        &[
            (DEBUG_UINT, 69, "debug_print_uint"),
            (78, 70, "pdf_get_flags"),
            (87, 70, "pdf_get_phase"),
        ],
        format!("G{}{}{}@\x60", number(0), number(1), number(0)),
        &[Function {
            args: 0,
            slots: &[32, 32, 32, 32],
            blocks: &[vec![
                call(0, 87, &[]),
                call(1, 78, &[]),
                op(32, 0, 8, &[number(0), immediate(16, 4)]),
                op(32, 2, 12, &[number(0), number(1)]),
                op(32, 2, 12, &[number(2), immediate(0x5100_0000, 4)]),
                call(3, DEBUG_UINT, &[number(2)]),
                ret(),
            ]],
        }],
    )
}

pub fn pdf_ordinary_metadata() -> String {
    program(
        258,
        "Local.Receipt.PdfOrdinaryMetadata",
        &[callable(&[32, 32]), callable(&[32])],
        &[
            (DEBUG_UINT, 69, "debug_print_uint"),
            (77, 70, "pdf_get_obj_num"),
            (78, 70, "pdf_get_flags"),
            (87, 70, "pdf_get_phase"),
        ],
        format!("G{}{}{}@\x60", number(0), number(1), number(0)),
        &[Function {
            args: 0,
            slots: &[32, 32, 32, 32],
            blocks: &[vec![
                call(0, 87, &[]),
                call(1, 78, &[]),
                op(32, 0, 8, &[number(0), immediate(16, 4)]),
                op(32, 2, 12, &[number(0), number(1)]),
                op(32, 2, 12, &[number(2), immediate(0x5100_0000, 4)]),
                call(3, DEBUG_UINT, &[number(2)]),
                call(1, 77, &[]),
                op(32, 2, 12, &[number(1), immediate(0x5200_0000, 4)]),
                call(3, DEBUG_UINT, &[number(2)]),
                ret(),
            ]],
        }],
    )
}
