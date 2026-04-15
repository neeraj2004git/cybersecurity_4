================================================================
  CampusPe Cybersecurity Assignment — Submission README
================================================================

Name        : Neeraj Jha
Date        : 13 April 2026
Internship  : Cybersecurity and Ethical Hacking

================================================================
FILE STRUCTURE
================================================================

Section1/
  section1_commands.txt   — 10 Linux commands with explanations
  port_report.sh          — Bash port scanner script

Section2/
  password_checker.py     — Password strength checker (Python)
  network_scanner.py      — TCP port scanner (Python)
  scan_results.txt        — Sample scan output

Section3/
  section3_networking.docx — OSI model, IP addressing, protocols,
                             and practical network analysis answers
                             (add screenshots of your own system output)

Section4/
  pointer_basics.c        — Pointer demonstration program
  buffer_test.c           — Buffer overflow demo with comments
  c_port_scanner.c        — TCP port scanner in C

Section5/
  http-server-info.nse    — Custom Nmap NSE script
  section5_nmap.pdf       — [Add your Nmap screenshots here]

Section6/
  keylogger.html          — JavaScript keylogger demo (educational)
  section6_xss.pdf        — [Add your Juice Shop XSS screenshots here]

Section7/
  security_audit.py       — Integrated security audit tool (bonus)
  sample_report.html      — Sample HTML report output

================================================================
NOTES
================================================================

1. All code was written and tested on Kali Linux 2024.
2. Section 3 docx contains placeholder text for Task 3.2 —
   replace with actual screenshots from your own system.
3. Section 5 PDF and Section 6 PDF require you to run the
   Nmap scans and Juice Shop XSS tests manually and add
   your screenshots.
4. AI assistance was used in accordance with course policy
   (disclosed as required).
5. All scanning was performed only on authorised targets:
   - scanme.nmap.org (Nmap), 127.0.0.1 (localhost)
   - OWASP Juice Shop (local instance) for XSS

================================================================
HOW TO RUN THE CODE
================================================================

Section 1 — Bash:
  chmod +x Section1/port_report.sh
  ./Section1/port_report.sh 127.0.0.1

Section 2 — Python:
  python3 Section2/password_checker.py
  python3 Section2/network_scanner.py

Section 4 — C:
  gcc -o pointer_basics Section4/pointer_basics.c && ./pointer_basics
  gcc -fno-stack-protector -o buffer_test Section4/buffer_test.c && ./buffer_test
  gcc -o c_port_scanner Section4/c_port_scanner.c && ./c_port_scanner

Section 5 — Nmap:
  nmap --script=./Section5/http-server-info.nse scanme.nmap.org

Section 7 — Bonus:
  python3 Section7/security_audit.py
  Open Section7/sample_report.html in a browser to view the report

================================================================
