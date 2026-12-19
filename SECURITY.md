# Security policy

NetworkGuard is a single-user local analysis project. The current review target is v18 on the main branch.

## Private reports

Use **Security → Report a vulnerability** on the repository when available. If private reporting is unavailable, open an issue asking @alaa-kadari for a private contact channel. Leave sensitive details out of public issues.

Include the affected version, operating system, Python version, expected behavior and observed impact. Use minimal synthetic data. Remove tokens, DNS names, real addresses, packet payloads and incident notes. Never attach a working database or personal capture.

## Operating boundaries

- Keep Streamlit bound to loopback. The dashboard has no user authentication.
- Use authorized interfaces only. Stop capture explicitly before closing the browser.
- Treat captures as sensitive. Use small, trusted inputs. Offline parsing loads files into memory.
- IP reputation and GeoIP actions disclose the selected address to the chosen provider. Map tiles load externally.
- Findings require review. Automatic case creation writes to local storage and does not enforce network policy.
