import os

import uvicorn

if __name__ == "__main__":
    # Access URLs can contain share tokens.
    uvicorn.run("proxy_manager.app:create_app", factory=True, host="0.0.0.0",
                port=int(os.getenv("PORT", "8080")), access_log=False)
