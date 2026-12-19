/*
    X OSINT PRO baseline rules. Written for this project; no third-party rule content.
    These are triage hints, not malware verdicts. Add your own rule files through
    the yara_rules_dir setting.
*/

rule XO_EICAR_Test_File
{
    meta:
        description = "EICAR antivirus test file (harmless industry test string)"
        severity = "low"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule XO_PowerShell_Encoded_Command
{
    meta:
        description = "PowerShell launched with an encoded command, often used to hide script content"
        severity = "medium"
    strings:
        $ps = "powershell" nocase
        $enc1 = " -enc " nocase
        $enc2 = " -encodedcommand " nocase
        $enc3 = " -e JAB" nocase
    condition:
        $ps and any of ($enc*)
}

rule XO_Office_Document_With_AutoExec_Macro
{
    meta:
        description = "OLE2 Office document containing an auto-executing macro entry point"
        severity = "medium"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "Document_Open" nocase
        $auto3 = "Workbook_Open" nocase
        $shell = "Shell" nocase
    condition:
        uint32(0) == 0xE011CFD0 and any of ($auto*) and $shell
}

rule XO_Executable_Embedded_In_Non_Executable
{
    meta:
        description = "Windows executable header found inside a file that does not start as an executable"
        severity = "medium"
    strings:
        $dos = "This program cannot be run in DOS mode"
    condition:
        uint16(0) != 0x5A4D and $dos
}

rule XO_Private_Key_Material
{
    meta:
        description = "PEM-encoded private key present in the file"
        severity = "medium"
    strings:
        $k1 = "-----BEGIN RSA PRIVATE KEY-----"
        $k2 = "-----BEGIN OPENSSH PRIVATE KEY-----"
        $k3 = "-----BEGIN EC PRIVATE KEY-----"
        $k4 = "-----BEGIN PRIVATE KEY-----"
    condition:
        any of them
}
