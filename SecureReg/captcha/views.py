"""
captcha/views.py - endpoints used by static/js/captcha.js.
"""
from django.http import Http404, HttpResponse, JsonResponse
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_GET

from accounts.ratelimit import rate_limit

from . import service
from .models import CaptchaChallenge


@require_GET
@rate_limit("captcha")   # SECURITY: stops bots harvesting images to train a solver
def new_challenge(request):
    challenge = service.create_challenge(request.GET.get("type"))
    resp = JsonResponse({
        "key": challenge.key,
        "kind": challenge.kind,
        "image_url": reverse("captcha:image", args=[challenge.key]),
    })
    resp["Cache-Control"] = "no-store"
    return resp


@require_GET
def image(request, key):
    challenge = CaptchaChallenge.objects.filter(key=key, expires_at__gt=timezone.now()).first()
    if challenge is None:
        raise Http404
    resp = HttpResponse(bytes(challenge.image), content_type="image/png")
    # SECURITY: never cache - each challenge must be fetched fresh and once.
    resp["Cache-Control"] = "no-store, max-age=0"
    return resp
