<h1 align="center">
  <br>
  <a href="https://github.com/robotshell/bigSpill"><img src="https://i.ibb.co/placeholder/bigspill.png" alt="bigSpill" style="width:100%"></a>
</h1>

# bigSpill

**bigSpill** is an F5 BIG-IP cookie decoder for Bug Bounty hunters and penetration testers.

It requests one or many targets, reads the persistence cookie that in-line F5 BIG-IP appliances insert, and decodes it into the internal pool member it points to, revealing private IP addresses, ports and pool names behind the load balancer.

bigSpill focuses on **mapping the internal topology** an F5 leaks on every response, not on noisy guessing

---

## 🚀 Features

- Decodes every common F5 BIG-IP cookie encoding:
  - **IPv4** default format (`1576861706.47873.0000`)
  - **IPv4** in hex and route-domain formats (`rd5o...ffffc0000201o80`)
  - **IPv6** format (`vi<hex>.<port>`)
- Recognises encrypted cookies and reports them as not decodable, so you can confirm a fix
- Extracts the backend pool name from the cookie name
- Single target, list of targets or stdin
- Accepts full URLs, bare hosts or host:port
- Scans several ports per host (--ports)
- Multi-threaded (--threads)
- Works even when the host answers 403 or 404, since the cookie is still set
- HTTP and SOCKS5 proxy support, custom headers and user agent
- Plain text export of members and JSON export of full results

---

## 🧠 What is the F5 BIG-IP cookie leak?

When an F5 BIG-IP load balancer uses cookie persistence, it adds a `Set-Cookie: BIGipServer<pool>=...` header so the client keeps hitting the same backend server.

By default that cookie is not encrypted. Its value is a reversible encoding of the backend's real address, so anyone who requests the site can decode the internal IP, port and pool name sitting behind the load balancer.

That maps the internal network for an attacker: external IP → internal IP, service ports and naming conventions, all without touching anything private.

bigSpill reports:

- The external target and the internal member it decodes to

- The pool name exposed by the cookie

- Whether the cookie is encrypted, so you can verify the remediation
---

## 📦 Installation

```bash
git clone https://github.com/robotshell/bigSpill.git
cd bigSpill
pip install -r requirements.txt
```

Python 3.9 or newer is required.

## ⚙️ Usage
```
python3 bigspill.py -u TARGET [options]

-u, --url TARGET        single target: url, host or host:port
-l, --list FILE         file with one target per line
--ports PORTS           ports for bare hosts (default 443,80)
--path PATH             request path (default /)
-T, --threads N         concurrent requests (default 20)
--timeout SECONDS       request timeout (default 8)
-H, --header HEADER     extra header, can be repeated
-ua, --user-agent UA    custom user agent
-p, --proxy PROXY       http or socks5 proxy
-k, --insecure          skip tls verification
-o, --output FILE       save decoded members to a text file
--json FILE             save full results to a json file
-v, --version           show version
```

## 🔍 Examples
Single host
```bash
python3 bigspill.py -u https://target.com
```

A list of hosts, several ports each
```bash
python3 bigspill.py -l hosts.txt --ports 443,80,8443 -o members.txt
```

Through Burp, ignoring the certificate
```bash
python3 bigspill.py -l hosts.txt -p http://127.0.0.1:8080 -k
```

Pipe hosts in and keep the full JSON
```bash
cat hosts.txt | python3 bigspill.py --json report.json
```

## 🔍 Example Output
```bash
  bigSpill v1.0.0
  f5 big-ip cookie topology disclosure · github.com/robotshell

[*] scanning 20 target(s)
[+] https://198.11.115.41:443 200 OK
    BIGipServer~Security~pool_HTTPS-IIQRP-P = 1576861706.47873.0000
      -> 10.0.253.93:443 [IPv4 · pool /Security/pool_HTTPS-IIQRP-P]
[+] https://198.11.115.78:443 403 Forbidden
    BIGipServer~Security~pool_HTTPS-DMZ-PING-D = 3809017866.47873.0000
      -> 10.0.9.227:443 [IPv4 · pool /Security/pool_HTTPS-DMZ-PING-D]

[*] 2 host(s) returned an F5 cookie, 2 pool member(s) disclosed
```

If the cookie is encrypted:

```
[+] https://target.com:443 200 OK
    BIGipServer~prod~web = !a1b2c3d4...
      -> encrypted, not decodable (cookie encryption may be enabled)
```

## 📐 Decoding Logic
A cookie is decoded when:

- Its name starts with `BIGipServer`, or its value matches a known F5 encoding

- For the default IPv4 format, the first number decodes to the IP (little-endian) and the second to the port (byte-swapped)

- For hex and route-domain formats, the address is read straight from the hex and the port from the decimal

- For IPv6, the 32 hex characters decode to the address and the port is byte-swapped

An encrypted cookie (value starting with `!`) is reported but not decoded, which is exactly what a correctly remediated host looks like.

## 🛠️ Remediation
Encrypt the BIG-IP persistence cookies so the value no longer exposes the backend. See F5 article [K14784](https://my.f5.com/manage/s/article/K14784).

## 📜 License
MIT License

## 🛡️ Responsible Usage

This tool is intended for:
- Authorized security testing.
- Bug bounty programs within scope.
- Research environments.

Important: Only run bigSpill against systems you are authorized to test, and treat the internal addresses it reveals as confidential. Always follow responsible disclosure policies.
