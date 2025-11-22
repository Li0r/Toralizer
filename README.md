# Toralizer Project Documentation:
-------------------------------
## Goal:
creat a Toralizer - a basic tool like curl that uses tor network for the requests, to "curl" to differnt pages
withput reviling our IP.

## Documentation:
I wrote in toralizer.h file.

## NOTE:
Tor is needed for the tool to run. The tool is for a linux x86_64.

## Example:

```
$ ./toralizer www.google.com 443
    [-] Connected succefully to Tor proxy at 127.0.0.1:9050
    [-] Handshake have been sent.
    [-] Handshake successful. Here are the different possible methods:
        [] 0x00: NO AUTHENTICATION REQUIRED
        [] 0x01: GSSAPI
        [] 0x02: USERNAME/PASSWORD
        [] 0x03-0x7F: IANA ASSIGNED
        [] 0x80-0xFE: RESERVED FOR PRIVATE METHODS
    [->] Method returned: 0x00
    Request bytes: 05 01 00 03 0E 77 77 77 2E 67 6F 6F 67 6C 65 2E 63 6F 6D 01 BB 
    [-] request have been sent.
    Response bytes: 05 00 00 01 00 00 00 00 00 00 
    [-] Request successful.

    [-] TLS handshake begins...
    [+] TLS handshake successful.
    [?] Enter from menu:
        [1] HEAD request
        [2] GET request
    1
    [?] Enter route (for root page type '/'):
        //
    HTTP/1.1 200 OK
    Content-Type: text/html; charset=ISO-8859-1
    Content-Security-Policy-Report-Only: object-src 'none';base-uri 'self';script-src 'nonce-YttICXfz5f1sn1Coxtd7Jw' 'strict-dynamic' 'report-sample' 'unsafe-eval' 'unsafe-inline' https: http:;report-uri https://csp.withgoogle.com/csp/gws/other-hp
    Accept-CH: Sec-CH-Prefers-Color-Scheme
    P3P: CP="This is not a P3P policy! See g.co/p3phelp for more info."
    Date: Sat, 22 Nov 2025 12:59:16 GMT
    Server: gws
    X-XSS-Protection: 0
    X-Frame-Options: SAMEORIGIN
    Expires: Sat, 22 Nov 2025 12:59:16 GMT
    Cache-Control: private
    Set-Cookie: AEC=AaJma5t-h-OXkNTOVZ91ipNinrlMOZ045kFl-uleFdiWD11ruAiklibCaXc; expires=Thu, 21-May-2026 12:59:16 GMT; path=/; domain=.google.com; Secure; HttpOnly; SameSite=lax
    Set-Cookie: NID=526=BmgoDfAyyl2QdZ6ywhGJBKL9yjWNweauJZNmXQn_36CScXzfmvPe-H9iFW9LXqU9WuNHTa-QMjPnPjrJwYSBFzupeo0nbt23KiVb4J7e1Cx3feeE4vq1MWrwFqJrNITykSrrVBHzVH3nxIDzaRZniNxK6tcGJyd3rrEzCnZZhHsRIYYPvWsIM1mUw4qlCGs-FkKUFZ0oRgdO1uNDCD2nBIMwoAjN; expires=Sun, 24-May-2026 12:59:16 GMT; path=/; domain=.google.com; HttpOnly
    Transfer-Encoding: chunked
    Alt-Svc: h3=":443"; ma=2592000,h3-29=":443"; ma=2592000
    Connection: close

    [-] Connection is closed.

```
