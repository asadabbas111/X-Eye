rule CTF_Flag {
    strings:
        $flag = /(flag|CTF)\{[^}\r\n]{1,256}\}/
    condition:
        $flag
}

rule Credential_Shapes {
    meta:
        sensitive = true
    strings:
        $key = /AKIA[A-Z0-9]{16}/
        $token = /gh[pousr]_[A-Za-z0-9]{30,255}/
        $private = /-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----/
    condition:
        any of them
}

rule Malware_Example_EICAR {
    strings:
        $marker = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $marker
}
