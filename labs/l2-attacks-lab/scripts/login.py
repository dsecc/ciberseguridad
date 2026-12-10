#!/usr/bin/env python3
import ssl, urllib.request, urllib.parse, http.cookiejar, re, argparse

p = argparse.ArgumentParser()
p.add_argument("--url", default="https://10.0.30.1/")
p.add_argument("-u", "--user", default="admin")
p.add_argument("-p", "--password", default="pfsense")
a = p.parse_args()

ctx = ssl._create_unverified_context()
cj = http.cookiejar.CookieJar()
op = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=ctx),
    urllib.request.HTTPCookieProcessor(cj))

html = op.open(a.url).read().decode(errors="ignore")
csrf = re.search(r'__csrf_magic[^>]*?value="([^"]+)"', html).group(1)

data = urllib.parse.urlencode({
    "__csrf_magic": csrf,
    "usernamefld": a.user,
    "passwordfld": a.password,
    "login": "Sign In",
}).encode()

r = op.open(urllib.request.Request(a.url, data=data))
body = r.read().decode(errors="ignore")
print(r.status, "OK" if ("Dashboard" in body or "Status" in body) else "revisar")
