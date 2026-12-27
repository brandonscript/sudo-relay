# Mac destination review

The Mac broker accepts only `/usr/bin/id -u` with a timeout of up to 30 seconds. A command policy can narrow that permission. Adding a different command to a policy cannot enable it on this broker.

## What runs as root

A separate account handles chat requests. The Mac reviewer fetches the command from the broker, displays the destination, and signs the decision and output preference. The broker checks the signature, request expiry, and current grants before launch.

The broker checks the console user, administrator membership, and sudo eligibility. It runs the fixed utility directly as root. That skips the normal sudo PAM session and logging plugins. Broader execution on macOS needs a separate security review.

## Before pairing

Use an existing Mac reviewer installation with a valid signing profile. The development setup requires two existing reviewer targets on the signing Mac. Compare the full digest for each role before installing. A destination starts locked until you grant access.

The destination deadline and Apple signing profile expire independently. Check both with `sudo-relay doctor`. Revocation cancels pending requests. A process that already started can finish.
