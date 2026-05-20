package conver

import "net/http"

var httpclient *http.Client

func init() {
	httpclient = &http.Client{}
}
