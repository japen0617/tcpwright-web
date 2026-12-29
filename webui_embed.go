package pcapconsole

import _ "embed"

// EmbeddedWebUIHTML 透過 Go 原生 embed 將離線網頁控制台打包進單一靜態執行檔。
//
//go:embed tcprewrite_web_ui.html
var EmbeddedWebUIHTML []byte
