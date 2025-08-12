# TP-Link Archer C64 Reboot Tool

This is a command-line tool written in Go to reboot a TP-Link Archer C64 router.

## Description

The tool authenticates with the router using the provided credentials, sends a reboot command, and then logs out.

## Usage

You can run the tool using `go run` or by building the binary first.

```sh
go run main.go --host <router_ip> --password <your_password>
```

### Flags

*   `--host`: The IP address or hostname of the router. Defaults to `192.168.0.1`.
*   `--password`: The admin password for the router. This flag is required.

## Build

To build a stripped and optimized binary, you can use the following command:

```bash
go build -o reboot_router.app -ldflags="-s -w" -gcflags="-B -l=4" main.go
```

## Acknowledgements

This project is heavily based on the work of Alexandr Erohin and their TP-Link Archer C6U client.
The original Python implementation that served as a reference can be found here:

[https://github.com/AlexandrErohin/TP-Link-Archer-C6U](https://github.com/AlexandrErohin/TP-Link-Archer-C6U/blob/107a856efdd73d8d2a9879300c0b14dcb9aeaf79/tplinkrouterc6u/client/c80.py)
