package inspect

import "strings"

// The canonical types: what the three methods' answers are mapped to, so that they can be compared. A type is named as
// the content model names it, except where modelRenames says otherwise.

const textType = "text"

// modelRenames are the model's labels whose canonical type has another name.
var modelRenames = map[string]string{"pebin": "pe", "bzip": "bzip2", "zlibstream": "zlib"}

// modelTypes maps each label the model can answer with to its canonical type. "unknown" and "empty" are not in it:
// they are no answer.
var modelTypes = func() map[string]string {
	m := map[string]string{}
	for _, l := range strings.Fields(modelTextLabels) {
		m[l] = textType
	}
	// Mail is text that carries other files, so it keeps its own name, as a form of text.
	for _, l := range []string{"eml", "mht"} {
		m[l] = l
	}
	for _, l := range strings.Fields(modelBinaryLabels) {
		m[l] = l
		if to, ok := modelRenames[l]; ok {
			m[l] = to
		}
	}
	return m
}()

// magicTypes maps the magic library's MIME types to canonical types. A type that is not here, and whose parents are not
// either, counts as no answer. Everything built on text/plain is text.
var magicTypes = map[string]string{
	"application/zip": "zip",
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document":   "docx",
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":         "xlsx",
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": "pptx",
	"application/vnd.oasis.opendocument.text":                                   "odt",
	"application/vnd.oasis.opendocument.spreadsheet":                            "ods",
	"application/vnd.oasis.opendocument.presentation":                           "odp",
	"application/epub+zip":                          "epub",
	"application/java-archive":                      "jar",
	"application/vnd.android.package-archive":       "apk",
	"application/x-7z-compressed":                   "sevenzip",
	"application/vnd.rar":                           "rar",
	"application/x-tar":                             "tar",
	"application/gzip":                              "gzip",
	"application/x-bzip2":                           "bzip2",
	"application/x-xz":                              "xz",
	"application/zstd":                              "zstd",
	"application/zlib":                              "zlib",
	"application/vnd.ms-cab-compressed":             "cab",
	"application/x-installshield":                   "cab",
	"application/x-cpio":                            "cpio",
	"application/vnd.debian.binary-package":         "deb",
	"application/x-rpm":                             "rpm",
	"application/x-xar":                             "xar",
	mimeISO:                                         "iso",
	mimeUDF:                                         "udf",
	mimeVMDK:                                        "vmdk",
	mimeVHD:                                         "vhd",
	mimeVHDX:                                        "vhdx",
	"application/x-ole-storage":                     "ole",
	"application/x-ms-installer":                    "msi",
	"application/msword":                            "doc",
	"application/vnd.ms-excel":                      "xls",
	"application/vnd.ms-powerpoint":                 "ppt",
	"application/vnd.ms-outlook":                    "outlook",
	"application/pdf":                               "pdf",
	"application/postscript":                        "postscript",
	"application/vnd.microsoft.portable-executable": "pe",
	"application/x-elf":                             "elf",
	"application/x-mach-binary":                     "macho",
	"application/x-java-applet":                     "javabytecode",
	"application/wasm":                              "wasm",
	"application/x-shockwave-flash":                 "swf",
	"application/x-chrome-extension":                "crx",
	"application/vnd.sqlite3":                       "sqlite",
	"application/x-bittorrent":                      "torrent",
	"application/vnd.tcpdump.pcap":                  "pcap",
	"application/vnd.apache.parquet":                "parquet",
	"application/vnd.ms-htmlhelp":                   "chm",
	"application/x-os2-hlp":                         "hlp",
	"application/x-ms-shortcut":                     "lnk",
	"application/onenote":                           "one",
	"application/dicom":                             "dicom",
	"application/vnd.apple.mpegurl":                 textType,
	"image/png":                                     "png",
	"image/jpeg":                                    "jpeg",
	"image/gif":                                     "gif",
	"image/bmp":                                     "bmp",
	"image/tiff":                                    "tiff",
	"image/webp":                                    "webp",
	"image/jp2":                                     "jp2",
	"image/x-icon":                                  "ico",
	"image/x-icns":                                  "icns",
	"image/vnd.adobe.photoshop":                     "psd",
	"image/vnd.dwg":                                 "dwg",
	"audio/mpeg":                                    "mp3",
	"audio/flac":                                    "flac",
	"audio/wav":                                     "wav",
	"audio/midi":                                    "midi",
	"application/ogg":                               "ogg",
	"video/mp4":                                     "mp4",
	"video/3gpp":                                    "3gp",
	"video/webm":                                    "webm",
	"video/matroska":                                "mkv",
	"video/x-flv":                                   "flv",
	"font/ttf":                                      "ttf",
	"font/otf":                                      "otf",
	"font/woff":                                     "woff",
	"font/woff2":                                    "woff2",
}

// embeddedTypes maps binwalk's signature names to canonical types, for its answer about the file itself.
var embeddedTypes = map[string]string{
	"zip": "zip", "7zip": "sevenzip", "rar": "rar", "cab": "cab", "tarball": "tar", "gzip": "gzip", "bzip2": "bzip2",
	"xz": "xz", "zstd": "zstd", "lzma": "lzma", "cpio": "cpio", "deb": "deb", "pe": "pe", "elf": "elf", "iso9660": "iso",
	"pdf": "pdf", "png": "png", "jpeg": "jpeg", "gif": "gif", "svg": textType, "squashfs": "squashfs", "dmg": "dmg",
}

// builtOn names the type each type is a form of: a docx is a zip.
var builtOn = map[string]string{
	"docx": "zip", "xlsx": "zip", "pptx": "zip", "xlsb": "zip", "odt": "zip", "ods": "zip", "odp": "zip",
	"epub": "zip", "jar": "zip", "apk": "jar", "xpi": "zip", "nupkg": "zip",
	"msi": "ole", "doc": "ole", "xls": "ole", "ppt": "ole", "outlook": "ole", "thumbsdb": "ole",
	"eml": textType, "mht": textType,
}

// IsA reports that t is kind, or a form of it.
func IsA(t, kind string) bool {
	for ; t != ""; t = builtOn[t] {
		if t == kind {
			return true
		}
	}
	return false
}

// holders are the types that normally hold embedded content, so that finding some in one is no caution: documents,
// archives and compressed streams (their members are checked as entries), disk images, compound documents and
// executables.
var holders = []string{
	"pdf", "zip", "sevenzip", "rar", "tar", "gzip", "bzip2", "xz", "zstd", "lzma", "cab", "cpio", "deb", "rpm", "xar",
	"iso", "udf", "vmdk", "vhd", "vhdx", "squashfs", "dmg", "ole", "pe", "elf", "macho",
}

// flagged are binwalk's names for what is a caution when found inside a file of another kind: executables and
// archives. binwalk has none for scripts or for Mach-O.
var flagged = map[string]bool{
	"pe": true, "elf": true, "zip": true, "7zip": true, "rar": true, "cab": true, "tarball": true, "gzip": true,
	"bzip2": true, "xz": true, "zstd": true, "lzma": true, "cpio": true, "deb": true,
}

// sized are binwalk's names for the formats whose size it reads from the format itself. For others it fills the size to
// the end of the file, which says nothing.
var sized = map[string]bool{"zip": true}
