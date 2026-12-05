# Public example sources

Use these upstream catalogs to add ordinary GUI applications and Office documents.
Each link pins the source revision used for this collection.
The original corpus and the additional collection have separate manifests.

## Windows applications

The [Microsoft Windows classic samples repository](https://github.com/microsoft/Windows-classic-samples)
uses the MIT license. The pinned revision is
`434f6002bdf9cf9829406c3ff2b33387982d6168`.

Each built project produces an i686 and x86_64 executable.

| Project | Upstream source | Output name (after architecture prefix) | Collection |
| --- | --- | --- | --- |
| Virtual list view | [Project directory](https://github.com/microsoft/Windows-classic-samples/tree/434f6002bdf9cf9829406c3ff2b33387982d6168/Samples/Win7Samples/winui/controls/common/vlistvw) | `vlistvw.exe` | Original |
| Rebar | [Project directory](https://github.com/microsoft/Windows-classic-samples/tree/434f6002bdf9cf9829406c3ff2b33387982d6168/Samples/Win7Samples/winui/controls/common/rebar) | `rebar.exe` | Original |
| Property sheet | [Project directory](https://github.com/microsoft/Windows-classic-samples/tree/434f6002bdf9cf9829406c3ff2b33387982d6168/Samples/Win7Samples/winui/controls/common/property) | `property.exe` | Original |
| Choose font | [Project directory](https://github.com/microsoft/Windows-classic-samples/tree/434f6002bdf9cf9829406c3ff2b33387982d6168/Samples/Win7Samples/winui/ChooseFont) | `choosefont.exe` | Additional |
| Mouse information | [Project directory](https://github.com/microsoft/Windows-classic-samples/tree/434f6002bdf9cf9829406c3ff2b33387982d6168/Samples/Win7Samples/winui/input/mouseinfo) | `mouseinfo.exe` | Additional |
| Tall menu | [Project directory](https://github.com/microsoft/Windows-classic-samples/tree/434f6002bdf9cf9829406c3ff2b33387982d6168/Samples/Win7Samples/winui/tallmenu) | `tallmenu.exe` | Additional |

## Office document examples

The [Apache POI examples repository](https://github.com/apache/poi) uses the Apache License 2.0.
The pinned revision is `35fda27eea50ca00a6e91550716f3e25fa1dfd36`.
Use the verified [POI 5.2.3 binary release](https://archive.apache.org/dist/poi/release/bin/poi-bin-5.2.3-20220909.tgz).

| Example | Upstream Java source | Output files | Collection |
| --- | --- | --- | --- |
| AligningCells | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/ss/AligningCells.java) | `ss-example-align.xlsx` | Original |
| BusinessPlan | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/ss/BusinessPlan.java) | `businessplan.xls`, `businessplan.xlsx` | Original |
| CalendarDemo | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/ss/CalendarDemo.java) | `calendar.xls`, `calendar.xlsx` | Original |
| ConditionalFormats | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/ss/ConditionalFormats.java) | `cf-poi.xls`, `cf-poi.xlsx` | Original |
| LoanCalculator | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/ss/LoanCalculator.java) | `loan-calculator.xls`, `loan-calculator.xlsx` | Original |
| TimesheetDemo | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/ss/TimesheetDemo.java) | `timesheet.xls`, `timesheet.xlsx` | Original |
| SimpleDocument | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/xwpf/usermodel/SimpleDocument.java) | `simple.docx` | Original |
| SimpleTable | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/xwpf/usermodel/SimpleTable.java) | `simpleTable.docx`, `styledTable.docx` | Additional |
| SimpleDocumentWithHeader | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/xwpf/usermodel/SimpleDocumentWithHeader.java) | `header.docx` | Additional |
| BetterHeaderFooterExample | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/xwpf/usermodel/BetterHeaderFooterExample.java) | `header2.docx` | Additional |
| HeaderFooterTable | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/xwpf/usermodel/HeaderFooterTable.java) | `headertable.docx` | Additional |
| Tutorial1 | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/xslf/Tutorial1.java) | `slides.pptx` | Additional |
| Tutorial2 | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/xslf/Tutorial2.java) | `text.pptx` | Additional |
| Tutorial3 | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/xslf/Tutorial3.java) | `title.pptx` | Additional |
| Tutorial4 | [Source](https://github.com/apache/poi/blob/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/xslf/Tutorial4.java) | `table.pptx` | Additional |

## Extend the collection

Browse the pinned [Windows UI samples](https://github.com/microsoft/Windows-classic-samples/tree/434f6002bdf9cf9829406c3ff2b33387982d6168/Samples/Win7Samples/winui),
[Word examples](https://github.com/apache/poi/tree/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/xwpf/usermodel),
[spreadsheet examples](https://github.com/apache/poi/tree/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/ss), and
[PowerPoint examples](https://github.com/apache/poi/tree/35fda27eea50ca00a6e91550716f3e25fa1dfd36/poi-examples/src/main/java/org/apache/poi/examples/xslf).

Two Windows projects remain candidates, not built artifacts:

- [Cursor](https://github.com/microsoft/Windows-classic-samples/tree/434f6002bdf9cf9829406c3ff2b33387982d6168/Samples/Win7Samples/winui/cursor): MinGW resource compilation failed.
- [SpinCube](https://github.com/microsoft/Windows-classic-samples/tree/434f6002bdf9cf9829406c3ff2b33387982d6168/Samples/Win7Samples/winui/controls/custom/spincube): requires additional project resources.

For each new example:

1. Record the upstream repository, immutable revision, source path, and license.
2. Review the source and select an ordinary, self-contained example.
3. Add the input files and SHA-256 hashes to a separate source manifest.
4. Record the toolchain versions, build commands, and any compatibility changes.
5. Build offline in a private output directory. Do not run the Windows executables.
6. Record each output filename, size, and SHA-256. Keep the generated bytes and licenses outside Git.

Do not replace the original qualified artifacts or report new samples as qualified before a separate validation.
