# Method

The tool only looks. It loads the home page as a visitor would, loads it once more posing as Google's crawler, asks for security.txt, opens a few secure connections and looks up public DNS records. It follows redirects, even to another website. It does not log in, submit forms, guess paths or passwords, scan ports, test for flaws or download linked documents.

| Check | Why it matters | What to do |
|---|---|---|
| Spam or gambling links | Someone may have changed your website | Ask your vendor to find how they got in, not only delete the links. Change passwords, update the software, and report the incident to whoever you must report to |
| Visit as a search engine | Some injected pages hide from normal visitors | As above |
| Certificate and https | Someone on the network could read what visitors send, or send them to another site | Renew early; send all traffic to https |
| TLS 1.0 and 1.1 | Old security methods that should no longer be used | Ask your host to disable them |
| Headers and cookies | Cheap protection that is often left off | Your web vendor can set these in the server settings |
| Version numbers | They help an attacker pick a known flaw | Hide them, and update the software |
| Lists of people | Personal details may be public without need | Keep what the law requires you to publish and mask the rest |
| SPF and DMARC | Forged mail in your name | Add SPF, then DMARC; tighten DMARC once your own mail passes |
| security.txt | People cannot report a fault to you | Publish a contact at /.well-known/security.txt |

## Limits

- Only the home page is read. Spam planted deeper in the site is missed.
- Hidden links are found by simple patterns in inline styles. Links hidden through style sheets or scripts are missed.
- Many newer computers cannot test for old TLS, so no warning does not prove it is switched off.
- Some spam is shown only to Google's own computers. Posing as its crawler will not reveal that. Google Search Console can.
- A firewall or office proxy may block the visit or change the result. Run it from an ordinary internet connection.
