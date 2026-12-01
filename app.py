"""Entry point for running VULNIX locally on Windows / VS Code."""

from config import HOST, PORT
from vulnix import create_app

app = create_app()

if __name__ == "__main__":
    # Never enable Flask debug mode in production or exposed runs
    print(f"VULNIX running at http://{HOST}:{PORT}")
    app.run(host=HOST, port=PORT, debug=False, use_reloader=False)
