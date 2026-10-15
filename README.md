<!-- README.md for your capstone. Replace everything in angle brackets. -->

# <Your capstone's name>

<One or two sentences: what it does and who it is for.>

## Setup

```bash
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
cp .env.example .env               # then fill in your provider
```

<If your app needs a second program running, such as a proxy or a local model,
say how to start it here. Otherwise delete this line.>

## Run

```bash
python main.py <path to an input file>     # no UI; the last line is the status
<your ui_command from capstone.json>       # the UI
```

## Check

```bash
python check_capstone.py .
```

## Known limitations

<The short, honest version of EVAL.md's known failures.>
