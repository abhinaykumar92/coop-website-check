# coop-website-check

A small, free check of your own website, made for urban and district co-operative banks, rural banks, co-operative societies, NBFCs and other organisations with little money for security.

It needs Python 3.9 or later and nothing else.

    python3 check.py yourwebsite.example

On Windows, type `python` in place of `python3`. Give your main domain, not a sub-page.

It prints what it found, most serious first. Forward the result to whoever looks after your website; they will know the technical words.

## What it looks for

- Gambling or spam links planted in the home page, including hidden ones. It reads the page a second time posing as Google's crawler, because some attacks show spam only to search engines. A firewall may block that visit
- No https, a certificate that is rejected or about to expire, no redirect to https, old TLS versions
- Missing protective headers, software versions on show, weak cookie settings
- Linked documents that look like lists of members, borrowers or voters (it reads only their names)
- SPF and DMARC records, which make it harder to send mail in your name
- A security.txt file

[METHOD.md](METHOD.md) explains each check and what to do about it.

## Please read

Run it only on a website you own, or when the owner has asked you to.

A clean result does not mean your website is safe. The tool sees only what a visitor can see, reads only the home page, and can be wrong. Confirm a finding before you act on it, and get a proper audit for anything that handles money or personal data.

It sends your domain name to Google's public DNS service (dns.google) to look up email records.

## Need help?

Open an issue on this repository. Do not put your organisation's name or any findings in it, because issues are public.

## Licence

MIT. See [LICENSE](LICENSE).
