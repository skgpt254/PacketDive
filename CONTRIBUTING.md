# Contributing to PacketDive

Start with the [offline walkthrough](README.md#offline-demo). Use a virtual
environment and run the test suite from the repository root.

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

## Report a problem

Open a [GitHub issue](https://github.com/skgpt254/PacketDive/issues) with your
OS, Python version, command, expected output and actual output. Use synthetic
packets to reproduce a problem. Keep real captures, credentials and private
network details out of issues, commits and screenshots.

## Submit a change

1. Discuss larger changes in an issue. Fork the repository and create a branch.
2. Add a focused test under `tests/` for the behavior you are changing. Use
   temporary directories and synthetic packets. Tests should work offline
   without elevated privileges.
3. Run the suite again. Update the README when commands or behavior change.
4. Open a pull request against `main`. Link the issue, describe the change
   and include the test results. Check that the diff contains no generated
   logs, captures or bytecode.

The project uses the [MIT license](LICENSE).
