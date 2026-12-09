__copyright__ = "Copyright 2017 Birkbeck, University of London"
__author__ = "Martin Paul Eve & Andy Byers"
__license__ = "AGPL v3"
__maintainer__ = "Birkbeck Centre for Technology and Publishing"

import json
import re
from urllib.parse import quote, unquote, urlencode, urlparse
import warnings

from collections import defaultdict
from django.conf import settings
from django.core.exceptions import ValidationError
from django.urls import reverse
from django.http import QueryDict
from django.utils import timezone
import requests
from requests.exceptions import HTTPError
import datetime

from utils import logic
from utils.logger import get_logger
from orcid import PublicAPI as OrcidAPI

logger = get_logger(__name__)


def retrieve_tokens(authorization_code, site):
    """Retrieves the access token for the given code

    :param authorization_code: (str) code provided by ORCID
    :site: Object implementing the AbstractSiteModel interface
    :return: ORCID ID or None
    """
    redirect_uri = build_redirect_uri(site)
    access_token_req = {
        "code": authorization_code,
        "client_id": settings.ORCID_CLIENT_ID,
        "client_secret": settings.ORCID_CLIENT_SECRET,
        "redirect_uri": redirect_uri,
        "grant_type": "authorization_code",
    }

    content_length = len(urlencode(access_token_req))
    access_token_req["content-length"] = str(content_length)
    base_url = settings.ORCID_TOKEN_URL

    logger.info("Connecting with ORCID on %s" % base_url)
    r = requests.post(base_url, data=access_token_req)
    try:
        r.raise_for_status()
    except HTTPError as e:
        logger.error("ORCID request failed: %s" % str(e))
        # after logging failure continue with an empty response
        # to avoid additional errors
        orcid_response = {}
    else:
        logger.info("OK response from ORCID")
        orcid_response = json.loads(r.text)

    access_token = orcid_response.get("access_token", None)
    orcid_id = orcid_response.get("orcid", None)

    if "expires_in" in orcid_response:
        expires = int(orcid_response.get("expires_in"))
        expiration_date = timezone.now() + datetime.timedelta(seconds=expires)
    else:
        expiration_date = None

    return access_token, expiration_date, orcid_id


def is_token_valid(orcid_id, token):
    """Checks an access token against the ORCID public API via HEAD reqeust
    :param orcid_id: (str) ORCID iD, bare or as a URI
    :param token: (str) the access token
    :raises ValidationError: if ORCID reports the token is not valid
    :return: True if ORCID accepted the token
    """
    # TODO: Build these from a base URL
    is_sandbox = "sandbox" in settings.ORCID_URL
    host = "pub.sandbox.orcid.org" if is_sandbox else "pub.orcid.org"
    result = COMPILED_ORCID_REGEX.search(orcid_id or "")
    bare_orcid_id = result.group(0) if result else orcid_id
    r = requests.head(
        f"https://{host}/v3.0/{bare_orcid_id}/record",
        headers={
            "Accept": "application/orcid+json",
            "Authorization": f"Bearer {token}",
        },
        timeout=10,
    )
    if r.status_code == 401:
        raise ValidationError(f"Token associated with {orcid_id} is not valid.")
    # Treat ORCID server errors like being unreachable, so callers can fall
    # back to the stored token instead of treating it as invalid.
    if r.status_code >= 500:
        r.raise_for_status()
    return r.status_code == 200


def revoke_token(token):
    """Asks ORCID to revoke an access token.
    :param token: (str) the access token
    :return: True if ORCID confirmed the token was revoked
    """
    #  revoke url is built from the token url with revoke rather than token
    # TODO: build these from a base url instead
    url = settings.ORCID_TOKEN_URL.rstrip("/").rsplit("/", 1)[0] + "/revoke"
    data = {
        "client_id": settings.ORCID_CLIENT_ID,
        "client_secret": settings.ORCID_CLIENT_SECRET,
        "token": token,
    }
    try:
        r = requests.post(url, data=data, timeout=10)
    except requests.exceptions.RequestException as e:
        logger.warning("ORCID token revoke request failed: %s", e)
        return False
    if r.status_code != 200:
        logger.warning("ORCID token revoke returned %s", r.status_code)
    return r.status_code == 200


def build_redirect_uri(site):
    """builds the landing page for ORCID requests
    :site: Object implementing the AbstractSiteModel interface
    :return: (str) Redirect URI for ORCID requests
    """
    return site.site_url(reverse("core_login_orcid"))


def get_orcid_record(orcid):
    try:
        logger.info("Retrieving ORCID profile for %s", orcid)
        is_sandbox = "sandbox" in settings.ORCID_URL
        api_client = OrcidAPI(
            settings.ORCID_CLIENT_ID, settings.ORCID_CLIENT_SECRET, sandbox=is_sandbox
        )
        search_token = api_client.get_search_token_from_orcid()
        return api_client.read_record_public(
            orcid,
            "record",
            search_token,
        )
    except HTTPError as e:
        logger.info("Couldn't retrieve profile with ORCID %s", orcid)
        logger.info(e)
    except Exception as e:
        logger.error("Failed to retrieve user details from ORCID API: %s")
        logger.exception(e)

    return None


def get_affiliation(summary):
    warnings.warn("Use get_affiliations instead.")
    if len(summary["employments"]["employment-summary"]):
        return summary["employments"]["employment-summary"][0]["organization"]
    elif len(summary["educations"]["education-summary"]):
        return summary["educations"]["education-summary"][0]["organization"]
    else:
        return None


def get_affiliations(summary):
    affils = []
    affils.extend([affil for affil in summary["employments"]["employment-summary"]])
    if not affils:
        affils.extend([affil for affil in summary["educations"]["education-summary"]])
    return affils


def get_orcid_record_details(orcid):
    details = defaultdict(lambda: None)
    record = get_orcid_record(orcid)
    if record:
        details["uri"] = record["orcid-identifier"]["uri"]
        details["orcid"] = record["orcid-identifier"]["path"]
        user_record = record["person"]
        # Order matters here, we want to get emails first in case anything
        # goes wrong with person details below
        # Only verified emails, since these are used to match the ORCID
        # record to an existing account at login.
        details["emails"] = [
            email["email"]
            for email in user_record["emails"]["email"]
            if email.get("verified")
        ]

        name = user_record.get("name", None)
        if name:
            if name.get("family-name", None):
                details["last_name"] = name["family-name"]["value"]
            if name.get("given-names", None):
                details["first_name"] = name["given-names"]["value"]

        affiliations = get_affiliations(record["activities-summary"])
        if affiliations:
            details["affiliations"] = affiliations
            details["affiliation"] = affiliations[0]["organization"]["name"]
            details["country"] = affiliations[0]["organization"]["address"]["country"]

    return details


def encode_state(next_url, orcid_action, flow_secret=None):
    """
    Encode information related to Janeway application state in a form that can
    be sent and received back from ORCiD authentication, independently
    of the redirect URI, which the ORCiD auth system must be able to predict.
    See https://info.orcid.org/documentation/integration-guide/customizing-the-sign-in-register-screen/#h-identify-the-researcher-by-a-custom-state-parameter

    :param next_url: a raw URL (can include its own query parameters)
    :param orcid_action: 'login' or 'register'
    :param flow_secret: a random value also stored in the user's session, used to
        tie the ORCID callback to the session that started the flow
    :return: a query string with percent-encoded paramater values
        that can be passed to ORCiD in a URL as a callback
    """
    querydict = QueryDict(mutable=True)
    if next_url:
        querydict["next"] = next_url
    if orcid_action:
        querydict["action"] = orcid_action
    if flow_secret:
        querydict["flow_secret"] = flow_secret
    encoded_state = querydict.urlencode(safe="/")
    return encoded_state


def decode_state(encoded_state):
    """
    :param encoded_state: a percent-encoded query string value
        like next=a&action=b&flow_secret=c
    :return: a QueryDict with entries for next_url, action and flow_secret
        like {'next':'a','action':'b','flow_secret':'c'}
    """
    return QueryDict(encoded_state)


COMPILED_ORCID_REGEX = re.compile(
    r"([0]{3})([0,9]{1})-([0-9]{4})-([0-9]{4})-([0-9]{3})([0-9X]{1})"
)


def orcid_lookup_values(orcid_id):
    """
    Returns the forms an ORCID iD may be stored in (bare iD or URI),
    for exact-match lookups.
    """
    return [
        orcid_id,
        f"https://orcid.org/{orcid_id}",
        f"http://orcid.org/{orcid_id}",
    ]


def validate_orcid(orcid):
    if not COMPILED_ORCID_REGEX.match(orcid):
        raise ValidationError(f"{orcid} is not a valid ORCID")


def normalized_orcid(orcid):
    url = urlparse(settings.ORCID_URL)
    result = COMPILED_ORCID_REGEX.search(orcid)
    if result:
        return f"{url.scheme}://{url.netloc}/{result.group(0)}"
    return ""
