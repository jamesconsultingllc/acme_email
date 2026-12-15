"""Local web interface for the ACME Email S/MIME client.

The interface is a small HTTP server bound to the loopback address. It runs
the same code as ``cli.py`` in a worker process, so private keys and mailbox
credentials never leave the machine.
"""
