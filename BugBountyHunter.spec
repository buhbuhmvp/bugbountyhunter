# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['bugbounty_hunter.py'],
    pathex=[],
    binaries=[],
    datas=[('cwe_catalog.json', '.')],
    hiddenimports=['bbh_report', 'bbh_capture', 'bbh_shots', 'cwe_catalog',
                   'bbh_validation', 'bbh_video', 'bbh_h1', 'exposure', 'cwe_verify',
                   # bbh_triple was MISSING here: the 3-stage proof (pre-test/control/trigger)
                   # worked from source but would have been absent from the compiled exe, failing
                   # silently into the CLI's try/except. Any new module MUST be listed here.
                   'bbh_triple'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='BugBountyHunter',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
