"""
captcha/views.py - JSON endpoint used by static/js/captcha.js.
"""
from django.http import JsonResponse
from django.views.decorators.http import require_GET

from accounts.ratelimit import rate_limit

from . import service


@require_GET
@rate_limit("captcha")   # SECURITY: stops bots harvesting images to train a solver
def new_challenge(request):
    """
    GET /captcha/new/ -> a check of a random type (photos, text, math or
    slider), never the type this session saw last. Nobody can ask for one
    particular type. JSON with the images inline as base64 data URIs; the id
    is bound to this session.
    The answer is NEVER in the response.
    """
    challenge = service.create_challenge(session=request.session)
    resp = JsonResponse(challenge.payload)
    resp["Cache-Control"] = "no-store"   # each challenge must be fetched fresh
    return resp
