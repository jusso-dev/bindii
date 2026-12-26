package scoring

import "testing"

// Which requests are about the same object, and which about none that can be
// guessed.
func TestObject(t *testing.T) {
	object := func(path, query, body string) uint64 {
		ev := &Event{Method: "GET", ContentType: "application/json"}
		ev.SetText(path, query, []byte(body))
		return ev.Object
	}
	for name, c := range map[string]struct{ path, query, body, path2, query2, body2 string }{
		"path":          {"/invoices/1001", "", "", "/invoices/1002", "", ""},
		"a file":        {"/invoices/1001.json", "", "", "/invoices/1002.json", "", ""},
		"two numbers":   {"/users/7/orders/1001", "", "", "/users/7/orders/1002", "", ""},
		"the other one": {"/users/7/orders/1001", "", "", "/users/8/orders/1001", "", ""},
		"query":         {"/invoice", "id=1001", "", "/invoice", "id=1002", ""},
		"named":         {"/invoice", "user_id=7&lang=en", "", "/invoice", "user_id=8&lang=en", ""},
		"JSON":          {"/invoice", "", `{"invoiceId":1001}`, "/invoice", "", `{"invoiceId":1002}`},
	} {
		a, b := object(c.path, c.query, c.body), object(c.path2, c.query2, c.body2)
		if a == 0 || b == 0 || a == b || a != object(c.path, c.query, c.body) {
			t.Errorf("%s: %x and %x", name, a, b)
		}
	}
	if object("/invoices/1001", "page=1", "") != object("/invoices/01001", "page=2", "") {
		t.Error("another page of it is another object")
	}
	for _, c := range [][3]string{
		{"/", "", ""}, {"/invoices", "page=2&per_page=50&at=1798272008", ""}, {"/invoices/latest", "", ""}, {"/invoices", "id=abc", ""},
		{"/objects/9f86d081884c7d659a2feaa0c55ad015", "", ""}, {"/orders/0e3cc6c1-5b0c-4c1b-9d39-6c5a3c0a8d11", "", ""},
		{"/tiles/12/3456/2345", "", ""}, {"/objects/12/3456789012345678901234567890123456abcd", "", ""}, {"/invoices", "", `{"qty":3,"price":100}`}, {"/invoices", "id=12345678901234567890", ""},
	} {
		if n := object(c[0], c[1], c[2]); n != 0 {
			t.Errorf("%v: %x", c, n)
		}
	}
}
