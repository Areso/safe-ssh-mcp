# get_php_info

`get_php_info()`

Collects PHP details from a remote Linux host via SSH: CLI version and SAPI,
installed CGI (php-cgi) and FPM (php-fpm) binaries with their versions/SAPIs,
whether php-fpm or php-cgi processes are currently running, and, if Apache
is installed, whether mod_php is enabled in its config and loaded.
