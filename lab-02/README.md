# Lab 02 - Python Encryption

The original PDF cipher implementations, REST API, web route paths, form field names and cipher calls are preserved. All five cipher pages use a compact English interface with the HUTECH logo, sidebar navigation and encryption/decryption forms. Results appear in a dialog with Copy and Close buttons. Runtime source and interface labels are in English, with comments removed.

## Run

From `Bai2/lab-02`:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows, activate with `.venv\Scripts\activate`.

Start the API in one terminal:

```bash
python api.py
```

Start the web application in another terminal:

```bash
python app.py
```

- Web interface and the five-cipher menu: http://127.0.0.1:5050/
- API request prefix: http://127.0.0.1:5000/api
- Optional alternative web port: `python app_extended.py`, then open http://127.0.0.1:5051/.

The API server has no GET homepage. Send POST requests to its cipher endpoints. The stylesheet, notification script and HUTECH logo are bundled locally, so the web interface does not require an Internet connection. The logo is the image referenced by the PDF.

The `app.run` settings retain `0.0.0.0` and debug mode from the PDF for lab use. To run on localhost without the debugger, use Flask CLI in separate terminals:

```bash
python -m flask --app api run --host 127.0.0.1 --port 5000 --no-debugger --no-reload
python -m flask --app app run --host 127.0.0.1 --port 5050 --no-debugger --no-reload
```

## PDF coverage

| Requirement | Implementation |
| --- | --- |
| Exercises 01-05 | Caesar, Vigenere, Rail Fence, Playfair and Transposition classes under `cipher/`; eleven POST routes in `api.py` |
| Exercise 06 | Existing Caesar page, `/encrypt` and `/decrypt` form routes |
| Extension 01 | Encryption/decryption pages for Vigenere, Rail Fence, Playfair and Transposition |
| Extension 02 | All five cipher pages linked from the main menu |
| Postman | Five request collections and the Globals file under `postman/` |

## Postman

1. Run `python api.py`.
2. Use the `bmtt-python` workspace specified in the PDF.
3. Import `postman/Globals.postman_globals.json` and confirm `base_url = http://127.0.0.1:5000/api`.
4. Import the five `*.postman_collection.json` files.
5. Send the eleven requests, using POST, `Content-Type: application/json`, and the supplied raw JSON bodies.

The collections retain requests and example responses. Automated JavaScript test scripts were removed as requested. HTTP verification does not represent a run inside the Postman desktop application.

## Preserved PDF behavior

The supplied algorithms have not been corrected or refactored. Caesar accepts A-Z characters without spaces. Both Caesar web forms validate text and integer keys before calling the original cipher; invalid input returns the form with an explanation and preserves the entered values. Both Playfair web forms check letters, keyword validity and the matrix produced by the original sample. Keywords must produce a complete 5x5 matrix without repeated letters; use I instead of J/j. Decryption requires a nonempty cipher text with an even number of letters. Invalid Playfair input returns the form with an explanation and preserves the entered values. The original Playfair padding behavior is retained. Transposition retains its original decryption limitation for some input lengths. The examples shown in the practical exercises are supported; these original limitations remain outside those examples.

The web forms apply these numeric-key conditions to both encryption and decryption:

- Caesar: an integer from 1 to 25.
- Rail Fence and Transposition: at least 3 text characters and an integer key from 2 to `text length - 1`. For `HELLO`, the allowed keys are 2, 3 and 4.

The allowed range updates beside each Key label as the text changes. Server validation enforces the same conditions and preserves rejected input. These additional web-form constraints prevent identity operations caused by degenerate keys; repeated characters can still produce identical plain and cipher text under a valid permutation. The original API retains the PDF behavior.

## Verification and cleanup

Verification covered the PDF examples, all five cipher pages, ten web form operations, exact result encoding and clipboard success/fallback behavior. Numeric-key checks covered both operations for all three numeric-key ciphers, integer parsing, lower/upper boundaries, short text, retained values, Unicode character counts and dynamic form limits. Caesar validation was also checked with invalid characters and missing fields. Playfair validation covered invalid characters, missing fields, invalid or repeated-letter keywords, matrix completeness, J/j handling and odd-length cipher text, while retaining the entered values. Both rejection and success paths were verified over actual loopback HTTP. Earlier API verification covered the eleven collection requests over actual loopback HTTP. Structural comparisons confirmed that the API and cipher implementations were unchanged, and web route calculations were preserved while their responses were updated to render the result dialog.

The test source, pytest configuration, development-only requirements, generated reports and test caches were removed after verification. The submission ZIP contains runtime source, templates, local interface assets, requirements, Postman request files and this guide.

The PDF Git submission workflow still requires the student's actual repository. No commits, pull requests or Postman session history have been generated on the student's behalf.
