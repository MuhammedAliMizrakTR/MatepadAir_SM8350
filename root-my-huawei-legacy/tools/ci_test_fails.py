#!/usr/bin/env python3
"""CI: basarisiz unit test adlarini JUnit XML raporlarindan cikarir.

Tek satirik ::error:: annotation icin kullanilir (GitHub adim basina
ilk 10 annotation'i tutar). Cikis: 'Class#method: mesaj || ...' veya
'no-xml-details'.
"""
import glob
import xml.etree.ElementTree as ET

OUT = []
for path in sorted(glob.glob('app/build/test-results/testDebugUnitTest/*.xml')):
    try:
        root = ET.parse(path).getroot()
    except Exception:
        continue
    for case in root.iter('testcase'):
        for child in list(case):
            if child.tag in ('failure', 'error'):
                msg = (child.get('message') or child.text or '')[:250]
                msg = ' '.join(msg.split())
                OUT.append(f"{case.get('classname')}#{case.get('name')}: {msg}")
print(' || '.join(OUT[:8]) if OUT else 'no-xml-details')
