package server

import (
	_ "embed"
	"net/http"
)

// notFoundPage, Pro Technologies alan adlarının ortak 404 sayfasıdır. Sunucu adresine
// tarayıcıyla girilince diğer sayfalardaki gibi bu görünür; sunucu kendini belli etmez.
//
//go:embed notfound.html
var notFoundPage []byte

func notFound(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	w.Write(notFoundPage)
}
