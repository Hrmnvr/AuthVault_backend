🔐 AuthVault Backend

The secure, easy-to-use authentication server for your projects.

🚀 Quick Start

Download/Clone this repository to your server machine.

Double-click start_server.bat.

Wait for the terminal to show your API KEY.

Important: Leave this window open while you want your auth system to be active.

⚙️ Configuration

You can edit config.json to change:

min_password_length: Minimum characters required.

require_api_key: Set to false to disable security (not recommended).

port: Change the server port (Default: 8000).

🌍 Global Access

To use this from anywhere in the world, download ngrok and run:
ngrok http 8000
Then, provide the ngrok URL to your frontend setup.
