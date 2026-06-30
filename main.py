from fastapi import FastAPI
from pydantic import BaseModel
from fastapi.responses import JSONResponse
import jwt  # PyJWT

app = FastAPI()

# The public key from the assignment — used to verify the token's signature
PUBLIC_KEY = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2okOHspNjgA+2rTLbeuY
cxiP/hG8C6Sb9iwg3yiLAA4HCnpITcbWCSelbvbYGuc3EbNy4xFyf5Cbj5DHJMID
EkryOgyd2giIIIBOUBj8S63uGcnRpOBh9NFatfNwheKuzsPuVNldu6A9cNteNpXc
WyJjG2axVfmq7i6SuKr1JoWYG7xTTAvKPujSl4OtsQfO3h5NepzdfXpr28oNnzfW
ed+zclR6BcmNNo/WVfJ4xyCLSf0BCOgdTgW6PdaChd1l9VDetJZVEgC5tkyvXsfI
SI6iyrYbKR0NEBSqq4XkadEjsCs4F1RncsS4LlgniT7GlkL9Mce3b0wGLs9/7ZIX
dQIDAQAB
-----END PUBLIC KEY-----"""

ISSUER = "https://idp.exam.local"
AUDIENCE = "tds-rb6lmgfl.apps.exam.local"


# This defines what the request body looks like: {"token": "..."}
class TokenRequest(BaseModel):
    token: str


@app.post("/verify")
def verify_token(body: TokenRequest):
    try:
        # Decode and verify the JWT in one step.
        # PyJWT will automatically check:
        #   - Signature (using the public key)
        #   - Expiry (exp must be in the future)
        #   - Issuer (iss must match)
        #   - Audience (aud must match)
        payload = jwt.decode(
            body.token,
            PUBLIC_KEY,
            algorithms=["RS256"],
            audience=AUDIENCE,
            issuer=ISSUER,
            options={"require": ["exp", "iss", "aud"]},
        )

        # Token is valid — return the claims from inside it
        return JSONResponse(
            status_code=200,
            content={
                "valid": True,
                "email": payload.get("email", ""),
                "sub": payload.get("sub", ""),
                "aud": payload.get("aud", AUDIENCE),
            },
        )

    except jwt.ExpiredSignatureError:
        # Token's expiry date has passed
        return JSONResponse(status_code=401, content={"valid": False})

    except jwt.InvalidAudienceError:
        # Token was meant for a different app
        return JSONResponse(status_code=401, content={"valid": False})

    except jwt.InvalidIssuerError:
        # Token came from a different identity provider
        return JSONResponse(status_code=401, content={"valid": False})

    except jwt.InvalidSignatureError:
        # Token was tampered with
        return JSONResponse(status_code=401, content={"valid": False})

    except Exception:
        # Any other problem (malformed token, missing fields, etc.)
        return JSONResponse(status_code=401, content={"valid": False})
