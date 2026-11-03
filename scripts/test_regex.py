import re

regex = r'(?i)\.exe.* -(enc|encoded|encodedcommand|e)\b'
s1 = '"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" -NoProfile -EncodedCommand VwByAGkAdA=='
s2 = 'powershell.exe -NoProfile -EncodedCommand VwByAGkAdA=='
s3 = 'powershell.exe -NoProfile -enc VwByAGkAdA=='
s4 = 'powershell.exe -NoProfile -e VwByAGkAdA=='

print('s1 match:', bool(re.search(regex, s1)))
print('s2 match:', bool(re.search(regex, s2)))
print('s3 match:', bool(re.search(regex, s3)))
print('s4 match:', bool(re.search(regex, s4)))

# Test rule 100101
regex_101 = r'(?i)(sekurlsa::|lsadump::|crypto::|privilege::debug|kerberos::|token::|comsvcs\.dll.*MiniDump|procdump.*lsass)'
c1 = r'rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 788 C:\Tools\lsass_dump.dmp full'
print('c1 match:', bool(re.search(regex_101, c1)))
