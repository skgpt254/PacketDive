# Contributing to PacketDive

Try the [offline demo](README.md#offline-demo) first. If it works, you have
everything you need to run the tests.

## Report a bug

[Open an issue](https://github.com/skgpt254/PacketDive/issues) with your
operating system, Python version and the command you ran. Tell us what you
expected and what happened. If you can, include a small example using
synthetic packets. Leave real captures, private addresses and credentials out
of the report.

## Send a fix

1. Fork the repository and create a branch. For a large change, open an issue
   first so we can discuss it.
2. Add a test in `tests/` that shows the problem. Use temporary files and
   synthetic packets so anyone can run it offline.
3. Make the fix and run `python -m unittest discover -s tests -v` from the
   project folder. Update the README if the commands or output changed.
4. Check your diff for logs and captures. Open a pull request against `main`
   with a short description, the test results and a link to the issue.
