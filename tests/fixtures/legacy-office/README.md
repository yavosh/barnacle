# Legacy Office controls

These two macro-free legacy documents contain the three lines in `inventory.txt`.
Use these fixed bytes for qualification. The generators can write different metadata on another run.

## Build

Use macOS `textutil` for DOC and Apache POI 5.2.3 with OpenJDK 21 for PPT.
Use the verified POI distribution from the [public examples build](../public-examples/README.md).
Run the generators in a scratch directory.

```sh
textutil -convert doc -output inventory.doc inventory.txt
java --class-path "$poi/*:$poi/lib/*" InventorySlide.java inventory.ppt
```

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| inventory.doc | 19456 | `3f15b86ef0d4a36d881e0665725f251299a5cecd132439ea69745500c1b8a530` |
| inventory.ppt | 10752 | `43446be9cce072e870a4310d2216f2b06b5df1ed68c600be0be15245ca4ecf6e` |

These ordinary controls do not establish complete legacy Office detection coverage.
