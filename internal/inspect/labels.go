package inspect

// Code in this file is taken from the metadata of Magika 1.1.0, model standard_v3_3 (assets/content_types_kb.min.json
// and the model's configuration, a copy of which is in testdata).

// The model's labels for text, all one canonical type.
const modelTextLabels = `
aidl appleplist asm asp autohotkey autoit awk batch bazel bib c clojure cmake cobol coffeescript cpp cs csproj
css csv dart diff dm dockerfile dxf elixir eml erb erlang fortran gemfile gemspec gitattributes gitmodules go
gradle groovy handlebars haskell hcl htaccess html ics ignorefile ini internetshortcut ipynb java javascript
jinja json jsonl julia kotlin latex lisp lua m3u m4 makefile markdown matlab mht mum objectivec ocaml pascal
pem perl php po powershell prolog proteindb proto python r randomtxt rdf rst rtf ruby rust scala scss sgml
shell smali solidity sql srt stltext sum svg swift tcl textproto toml tsv twig txt typescript vba vcxproj
verilog vhdl vtt vue winregistry xml yaml yara zig
`

// The model's other labels, each its own canonical type unless modelRenames says otherwise.
const modelBinaryLabels = `
3gp ace ai apk applebplist bmp bzip cab cat chm coff crt crx deb dex dicom dmg doc docx dsstore dwg elf emf
epub flac flv gif gzip h5 hlp icns ico iso jar javabytecode jp2 jpeg lha lnk macho midi mkv mp3 mp4 mscompress
msi npy npz nupkg odp ods odt ogg one onnx otf outlook parquet pcap pdb pdf pebin pickle png postscript ppt
pptx psd pythonbytecode pytorch qt rar rpm sevenzip snap sqlite squashfs stlbinary swf tar tga thumbsdb tiff
torrent ttf wasm wav webm webp wmf woff woff2 xar xls xlsb xlsx xpi xz zip zlibstream
`
