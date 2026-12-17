# 🌐 small-dns

A recursive DNS resolver written from scratch in Python. It uses no DNS libraries, just `socket`, `struct` and raw bytes.

You give it a name like `bbc.co.uk`. It starts at a root server, follows referrals down the tree, follows CNAME aliases, and gives you back the IP addresses, the same way your ISP's resolver does every time you open a website.

```text
$ python -c 'from dns_resolver import resolver; print(resolver.resolve("www.github.com"))'
['140.82.121.4']
```

---

## 💡 Why

I'm a web developer (PHP / Laravel / JS). I've typed thousands of domain names without knowing what actually happens between pressing Enter and the first byte arriving. This project is how I'm finding out.

The rules I set for myself:

- **No `dnspython`, no `socket.gethostbyname`.** Every byte of the query is built by hand and every byte of the reply is parsed by hand.
- **Read the RFC, not a tutorial.** [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035) is the source of truth.
- **Test everything.** Parsers are tested with handcrafted byte strings, and the resolver is tested against a fake network.
- **Understand the layers underneath.** That means sockets, syscalls (`strace`), file descriptors, UDP and ports. This project is also my first step toward networking fundamentals (CompTIA Network+).

---

## 🔍 How it works

DNS is a tree, and no single server knows everything. The resolver asks its way down:

```text
                    resolve("bbc.co.uk")
                            │
   ┌────────────────────────▼────────────────────────┐
   │  a.root-servers.net   198.41.0.4                │  "I don't know bbc.co.uk,
   │                                                 │   but here are the .uk servers"
   └────────────────────────┬────────────────────────┘   (NS + glue A record)
                            │ referral
   ┌────────────────────────▼────────────────────────┐
   │  .uk nameserver        213.248.216.1            │  "Ask the bbc.co.uk servers"
   └────────────────────────┬────────────────────────┘
                            │ referral
   ┌────────────────────────▼────────────────────────┐
   │  dns0.bbc.co.uk        198.51.44.9              │  "bbc.co.uk is 151.101.x.81"
   └────────────────────────┬────────────────────────┘
                            │ answer
                            ▼
              ['151.101.0.81', '151.101.64.81', ...]
```

If the answer is a **CNAME** (an alias, like `www.bbc.co.uk → bbc.co.uk`), the resolver starts again from the root with the new name.

### One query, byte by byte

Every DNS message has the same layout:

```text
┌──────────────┬──────────────┬──────────┬─────────────┬────────────┐
│ Header       │ Question     │ Answers  │ Authorities │ Additional │
│ 12 bytes     │ name+type+   │ records  │ records     │ records    │
│ id, flags,   │ class        │          │ (NS = "ask  │ (glue: IPs │
│ 4 counts     │              │          │  them")     │  of the NS)│
└──────────────┴──────────────┴──────────┴─────────────┴────────────┘
```

Names are encoded as length-prefixed labels, and replies compress repeated names with **pointers** back to earlier bytes:

```text
03 77 77 77  06 67 6f 6f 67 6c 65  03 63 6f 6d  00        c0 0c
 3  w  w  w   6  g  o  o  g  l  e   3  c  o  m  end       ↑ pointer: "same name as at offset 12"
```

---

## ✅ What works

| Area | Status |
|---|---|
| Build a query (header, flags, encoded name) | ✅ |
| Send over UDP, timeout, check the reply ID | ✅ |
| Parse the header and flags | ✅ |
| Parse names, including compression pointers | ✅ |
| Parse records: **A**, **AAAA**, **NS**, **CNAME** (others kept as raw bytes) | ✅ |
| Bounds checks on truncated or malformed replies | ✅ |
| Follow referrals using glue records | ✅ |
| Follow CNAME chains | ✅ |
| Protection against referral loops and CNAME loops (limit of 10) | ✅ |
| Unit tests for every layer, plus a monkeypatched fake network for the resolver | ✅ |

---

## 🗺️ Roadmap

- [x] **1. Build a query.** Header, flags and name encoding.
- [x] **2. Send and receive.** UDP socket and reply validation.
- [x] **3. Parse records.** Names, pointers, and A / AAAA / NS / CNAME.
- [x] **4. Follow referrals.** Root → TLD → authoritative server, glue, CNAME.
- [ ] **5. Edge cases**
  - [ ] Retry over **TCP** when the reply is truncated (`TC=1`)
  - [ ] **NXDOMAIN** (`rcode=3`, SOA in authorities): "this name doesn't exist"
  - [ ] **NS without glue**: resolve the nameserver's own name first
  - [ ] Retries and fallback to other root servers
  - [ ] Protection against compression-pointer loops
- [ ] **6. Caching.** Remember answers until their TTL expires.
- [ ] **7. Extras**
  - [ ] CLI with a `dig +trace`-style output
  - [ ] Run as a local DNS server that the OS can use
  - [ ] IPv6 transport
  - [ ] EDNS0 for bigger UDP replies

---

## 🚀 Running it

The project uses [uv](https://docs.astral.sh/uv/) and Python 3.12+.

```bash
uv sync
```

```bash
uv run python -c 'from dns_resolver import resolver; print(resolver.resolve("bbc.co.uk"))'
```

```bash
uv run pytest
```

The tests never touch the network. The resolver tests replace `transport.send_query` with a fake that answers from a dictionary of prepared messages, and record every server it was asked.

---

## 📁 Project structure

```text
src/dns_resolver/
├── query.py          build the query packet (header + question)
├── transport.py      UDP socket: send, receive, validate the reply ID
├── response.py       parse the reply: header, names, pointers, records
├── resolver.py       the iterative resolver: referrals, glue, CNAMEs
└── constants/
    ├── header_flags.py     flag bit positions (QR, AA, TC, RD, ...)
    └── response_types.py   record types (A=1, NS=2, CNAME=5, AAAA=28)

tests/                one test file per module
```

---

## 📚 Things I learned along the way

- Why you parse with **offsets into the full message** instead of slicing it: compression pointers are absolute offsets.
- How `struct` turns bytes into numbers (`>H`, `>I`), and why DNS uses **big-endian** (network byte order).
- What **glue records** are and the chicken-and-egg problem they solve.
- Why IPv6 addresses look the way they do, and how `2001:0db8:0000::1` gets shortened.
- What a Python `socket` really is: a thin wrapper over the C BSD sockets API. With `strace`, you can watch `socket() → sendto() → poll() → recvfrom() → close()`.
- What a **file descriptor** is, and why the first socket a process opens is almost always `3`.
- How pytest **fixtures** and **monkeypatch** work, similar to Laravel's `Http::fake()`.

---

## 📖 References

- [RFC 1034](https://datatracker.ietf.org/doc/html/rfc1034): DNS concepts
- [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035): DNS implementation and message format
- [RFC 3596](https://datatracker.ietf.org/doc/html/rfc3596): AAAA records
- [RFC 5952](https://datatracker.ietf.org/doc/html/rfc5952): how to write IPv6 addresses
- [IANA root servers](https://www.iana.org/domains/root/servers)
