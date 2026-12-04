# SecureNotes

## Project Overview

SecureNotes is a web application developed for the Secure Application Programming module. The application allows users to securely register, log in and manage their personal notes.

The project investigates common web application vulnerabilities and demonstrates appropriate security controls.

## Technologies Used

- Node.js
- Express.js
- SQLite
- EJS
- HTML and CSS
- Helmet
- Playwright

## Installation and Configuration

Requirements:

- Node.js supporting node:sqlite
- npm
- Git

Clone the repository:

`git clone https://github.com/davidbconstantin/Secure-Application-Programming.git`

Open the project directory containing package.json.

Install dependencies:

`npm install`

Start the application:

`npm start`

Open the application at:

http://127.0.0.1:3000

The SQLite database is automatically created when the application starts.

The DB_FILE environment variable can be used to select a separate database. The PORT environment variable can be used to configure the application port.

## Application Features

- Account registration
- User authentication
- Create personal notes
- View personal notes
- Search notes
- Delete notes
- Secure logout

## Security Controls

- Parameterised SQL queries
- Salted password hashing using scrypt
- Server-side input validation
- Output encoding
- Safe DOM manipulation
- Secure session management
- CSRF protection
- HTTP security headers
- Access control
- Login rate limiting
- Security logging and monitoring

## Repository Structure

| Branch | Description |
|---|---|
| main | Final secure implementation |
| insecure | Vulnerability investigation and demonstrations |
| secure | Security controls and testing |

## Automated Testing

Install the Playwright browser:

`npx playwright install chromium`

Run the automated tests:

`npm test`

The project includes 12 automated functional and security tests covering authentication, note management, access control, CSRF protection and session management.

## Security Logging

Security events are recorded in logs/security.log.

The application uses three logging levels:

- INFO – Normal application activities
- WARN – Rejected or suspicious activities
- ERROR – Unexpected application errors

Passwords and private note content are not recorded in security logs.

## Project Limitations

The application was developed for educational purposes and tested in a local environment.

Future improvements include more extensive vulnerability testing, HTTPS deployment, persistent session storage and automated security monitoring.

## Security Notice

The insecure branch is intended for educational demonstrations only. It should not be deployed publicly or used with real user information.