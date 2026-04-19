# Test_Memory_LLM
Testing Different memory strategy for working with LLM

## OpenAI Key GUI

A local Python GUI application is included for saving and loading an `OpenAI API key`.

### Features

- lets you enter an `OPENAI` key through a graphical interface
- stores the key encrypted on disk with Windows `DPAPI`
- the encrypted file can only be decrypted by the same Windows user on the same machine
- includes a button to test the connection to the OpenAI API

### Run

```powershell
python MainForm.py
```

### Storage path

The file is stored outside the repository, by default at:

```text
%LOCALAPPDATA%\TestMemoryLLM\openai_key.json
```

### Security notes

- the key is not stored in plain text
- encryption is tied to the current Windows account
- if someone has access to your Windows profile and runs the app as you, they can load the key
