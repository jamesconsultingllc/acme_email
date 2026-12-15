#!/usr/bin/env python3
"""Command line entry point of the ACME e-mail S/MIME client.

The implementation lives in the installable package (certbot_castle.client);
this script only keeps ``python cli.py ...`` working.
"""

from certbot_castle.client import main, parse_args, process_args

if __name__ == "__main__":

    args = parse_args()
    main(args)
