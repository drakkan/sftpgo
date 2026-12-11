SFTPGo allows you to securely share your files over SFTP and optionally over HTTP/S, FTP/S and WebDAV as well.
Several storage backends are supported: local filesystem, encrypted local filesystem, S3 (compatible) Object Storage,
Google Cloud Storage, Azure Blob Storage, other SFTP servers.

SFTPGo runs as a Windows service named "SFTPGo". Use the "Service Control" shortcut in the Start menu,
or run "sftpgo.exe service --help" from an administrator prompt, to manage it.

If this is your first installation please open the web administration panel:

http://localhost:8080/web/admin

and complete the initial setup.

Users can access the web client at:

http://localhost:8080/web/client

The SFTP service is available, by default, on port 2022.

If the SFTPGo service does not start, make sure that TCP ports 2022 and 8080 are not used by other services
or change the SFTPGo configuration to suit your needs. Check the log file for details:

C:\ProgramData\SFTPGo\logs\sftpgo.log

Default data location:

C:\ProgramData\SFTPGo

Configuration file location:

C:\ProgramData\SFTPGo\sftpgo.json

The installer does not overwrite an existing sftpgo.json. The default configuration for the installed
version is always available as:

C:\ProgramData\SFTPGo\sftpgo_default.json

Directory to create environment variable files to set configuration options:

C:\ProgramData\SFTPGo\env.d

It is recommended that you set custom configurations as environment variables by creating files in
the env.d directory, for example a file named sftpgo.env containing:

SFTPGO_HTTPD__BINDINGS__0__PORT=9090

This eliminates the need to merge your changes with the default configuration file after each update.
You can simply replace the configuration file with the default one after updating SFTPGo.
Restart the SFTPGo service to apply configuration changes.

Documentation:

https://docs.sftpgo.com/latest/

Source code:

https://github.com/drakkan/sftpgo

If you find a bug please open an issue:

https://github.com/drakkan/sftpgo/issues

If you want to suggest a new feature or have a question, please start a new discussion:

https://github.com/drakkan/sftpgo/discussions
