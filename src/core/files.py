__copyright__ = "Copyright 2017 Birkbeck, University of London"
__author__ = "Martin Paul Eve & Andy Byers"
__license__ = "AGPL v3"
__maintainer__ = "Birkbeck Centre for Technology and Publishing"

from io import StringIO
import mimetypes as mime
import os
from uuid import uuid4
from wsgiref.util import FileWrapper
from lxml import etree
import shutil
import magic
import hashlib

from bs4 import BeautifulSoup
from django.conf import settings
from django.contrib import messages
from django.http import Http404
from django.http import StreamingHttpResponse, HttpResponseRedirect, HttpResponse
from django.shortcuts import get_object_or_404
from django.utils.html import strip_tags
from django.utils.text import slugify
from django.views.decorators.cache import patch_cache_control
from pdfminer.converter import TextConverter
from pdfminer.layout import LAParams
from pdfminer.pdfdocument import PDFDocument
from pdfminer.pdfinterp import PDFResourceManager, PDFPageInterpreter
from pdfminer.pdfpage import PDFPage
from pdfminer.pdfparser import PDFParser

from utils import models as util_models
from utils.logger import get_logger

logger = get_logger(__name__)

TEMP_DIR = os.path.join(settings.BASE_DIR, "files", "temp")

EDITABLE_FORMAT = (
    "application/rtf",
    "application/x-rtf",
    "text/richtext",
    "application/msword",
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.oasis.opendocument.text",
)

IMAGE_MIMETYPES = (
    "image/jpeg",
    "image/jpg",
    "image/png",
    "image/gif",
    "image/tiff",
    "image/avif",
)

XML_MIMETYPES = (
    "application/xml",
    "text/xml",
)

HTML_MIMETYPES = ("text/html", "application/xhtml+xml")

PDF_MIMETYPES = {
    "application/pdf",
    "application/x-pdf",
}


MIMETYPES_WITH_FIGURES = XML_MIMETYPES + HTML_MIMETYPES
CROSSREF_XSL = "NLM.JATS2Crossref.v3.1.1.xsl"


def mkdirs(path):
    """
    Creates a directiroy structure if it doesn't already exist.
    :param path: a file path eg /home/user/folder/
    :return: None
    """
    if not os.path.exists(path):
        os.makedirs(path)


def create_temp_file(content, filename):
    """
    Creates a temp file and writes content to it.
    :param content: Contents of file to be created.
    :param filename: Filename of the temp file
    :return: Temp file's path eg /src/files/temp/temp.txt
    """
    filename = "{uuid}-{filename}".format(uuid=uuid4(), filename=filename)

    # Check if the temp folder exists and, if not, create it.
    mkdirs(TEMP_DIR)
    filepath = os.path.join(TEMP_DIR, filename)

    temp_file = open(filepath, "w", encoding="utf-8")
    temp_file.write(content)
    temp_file.flush()
    temp_file.close()

    return filepath


def copy_local_file_to_article(
    file_to_handle,
    file_name,
    article,
    owner,
    label=None,
    description=None,
    replace=None,
    galley=False,
):
    """Copy a local file into an article's folder with appropriate mime type and permissions.

    :param file_to_handle: the uploaded file object we need to handle
    :param file_name: the name of the file
    :param article: the article to which the file belongs
    :param owner: the owner of the file
    :param label: the file's label (or title)
    :param description: the description of the item
    :param replace: the file to which this is a revision or None
    :return: a File object that has been saved in the database
    """

    original_filename = str(file_name)

    # N.B. os.path.splitext[1] always returns the final file extension, even in a multi-dotted (.txt.html etc.) input
    filename = str(uuid4()) + str(os.path.splitext(original_filename)[1])
    folder_structure = os.path.join(
        settings.BASE_DIR, "files", "articles", str(article.id)
    )

    copy_file_to_folder(file_to_handle, filename, folder_structure)

    file_mime = guess_mime(filename)

    from core import models

    new_file = models.File(
        mime_type=file_mime,
        original_filename=original_filename,
        uuid_filename=filename,
        label=label,
        description=description,
        owner=owner,
        is_galley=galley,
        article_id=article.pk,
    )

    new_file.save()

    return new_file


def save_file_to_article(
    file_to_handle,
    article,
    owner,
    label=None,
    description=None,
    replace=None,
    is_galley=False,
    save=True,
    subdir="",
):
    """Save a file into an article's folder with appropriate mime type and permissions.

    :param file_to_handle: the uploaded file object we need to handle
    :param article: the article to which the file belongs
    :param owner: the owner of the file
    :param label: the file's label (or title)
    :param description: the description of the item
    :param replace: the file to which this is a revision or None
    :param subdir: a str represnting a subdir path (e.g "/reviews/1/")
    :return: a File object that has been saved in the database
    """

    if isinstance(file_to_handle, str):
        original_filename = os.path.basename(file_to_handle)
    else:
        original_filename = str(file_to_handle.name)

    # N.B. os.path.splitext[1] always returns the final file extension, even in a multi-dotted (.txt.html etc.) input
    filename = str(uuid4()) + str(os.path.splitext(original_filename)[1])
    folder_structure = os.path.join(
        settings.BASE_DIR, "files", "articles", str(article.id)
    )
    if subdir:
        folder_structure = os.path.join(folder_structure, subdir)

    if not os.path.exists(folder_structure):
        mkdirs(folder_structure)

    if save:
        save_file_to_disk(file_to_handle, filename, folder_structure)
        file_mime = file_path_mime(os.path.join(folder_structure, filename))
    else:
        shutil.move(
            os.path.join(folder_structure, original_filename),
            os.path.join(folder_structure, filename),
        )
        file_mime = guess_mime(filename)

    from core import models

    new_file = models.File(
        mime_type=file_mime,
        original_filename=original_filename,
        uuid_filename=filename,
        label=label,
        description=description,
        owner=owner,
        is_galley=is_galley,
        article_id=article.pk,
    )

    new_file.save()

    return new_file


def guess_mime(filename):
    """Attempt to ascertain the MIME type of a file

    :param filename: the filename of which to guess the type
    :return: the MIME type
    """
    file_mime = mime.guess_type(filename)

    try:
        file_mime = file_mime[0]
    except IndexError:
        file_mime = "unknown"
    if not file_mime:
        file_mime = "unknown"

    return file_mime


def file_path_mime(file_path):
    mime = magic.from_file(file_path, mime=True)
    return mime


def check_in_memory_mime(in_memory_file):
    mime = magic.from_buffer(in_memory_file.read(), mime=True)
    return mime


def copy_file_to_folder(file_to_handle, filename, folder_structure):
    """Copy a local file to the disk in the specified folder

    :param file_to_handle: the file itself
    :param filename: the filename to save as
    :param folder_structure: the folder structure
    :return: None
    """
    # create the folder structure
    if not os.path.exists(folder_structure):
        os.makedirs(folder_structure)

    path = os.path.join(folder_structure, str(filename))

    # write the file to disk
    import shutil

    shutil.copy(file_to_handle, path)

    return path


def copy_article_file(article_to_copy_from, file_to_copy, article_to_copy_to):
    """
    Copies an article file to another article location.
    :param file_to_copy: A file object
    :param article_to_copy_to: An Article object
    :return: None
    """
    copy_to_folder_structure = os.path.join(
        settings.BASE_DIR, "files", "articles", str(article_to_copy_to.id)
    )
    file_path = os.path.join(copy_to_folder_structure, file_to_copy.uuid_filename)
    mkdirs(copy_to_folder_structure)
    shutil.copy(file_to_copy.get_file_path(article_to_copy_from), file_path)


def save_file_to_disk(file_to_handle, filename, folder_structure, chunk=True):
    """Save a file to the disk in the specified folder

    :param file_to_handle: the file itself
    :param filename: the filename to save as
    :param folder_structure: the folder structure
    :return: None
    """
    # create the folder structure
    if not os.path.exists(folder_structure):
        os.makedirs(folder_structure)

    path = os.path.join(folder_structure, str(filename))

    # write the file to disk
    with open(path, "wb") as fd:
        if chunk:
            for chunk in file_to_handle.chunks():
                fd.write(chunk)
        else:
            fd.write(file_to_handle)


def get_file(file_to_get, article, as_bytes=False):
    """Returns the content of a file using standard python open procedures (no encoding).

    :param file_to_get: the file object to retrieve
    :param article: the associated article
    :return: the contents of the file
    """
    path = os.path.join(
        settings.BASE_DIR,
        "files",
        "articles",
        str(article.id),
        str(file_to_get.uuid_filename),
    )

    if not os.path.isfile(path):
        return ""

    if as_bytes:
        with open(path, "rb") as contents:
            return contents.read()

    try:
        with open(path, "r") as content_file:
            content = content_file.read()
            return content
    except UnicodeDecodeError:
        with open(path, "r", encoding="utf-8") as content_file:
            content = content_file.read()
            return content


def render_xml(file_to_render, article, xsl_path=None, recover=False):
    """Renders XML with the given XSL path or the default XSL.

    :param file_to_render: the file object to retrieve and render
    :param article: the associated article
    :param xsl_path: optional path to a custom xsl file
    :return: a transform of the file to through the XSLT processor
    """

    path = os.path.join(
        settings.BASE_DIR,
        "files",
        "articles",
        str(article.id),
        str(file_to_render.uuid_filename),
    )

    if not os.path.isfile(path):
        util_models.LogEntry.add_entry(
            types="Error",
            description="The required XML file for a transform {0} was not found".format(
                path
            ),
            level="Error",
            actor=None,
            target=article,
        )
        logger.debug("Bad/no file for XSLT transform")
        return ""

    if xsl_path is not None:
        logger.debug("Rendering engine using {}".format(xsl_path))

    if not os.path.isfile(xsl_path):
        logger.error("The required XSLT file {} was not found".format(xsl_path))
        xsl_path = os.path.join(settings.BASE_DIR, "transform/xsl/default.xsl")
        logger.debug("Rendering engine using {}".format(xsl_path))

    return transform_with_xsl(path, xsl_path, recover=recover)


def transform_with_xsl(xml_path, xsl_path, recover=False):
    try:
        xml_dom = etree.parse(xml_path)
    except etree.XMLSyntaxError as e:
        if recover:
            logger.error(e)
            parser = etree.XMLParser(recover=True)
            xml_dom = etree.parse(xml_path, parser=parser)
        else:
            raise
    # Journals can upload their own XSLT, so stop it reading or writing files
    # and network resources.
    xsl_transform = etree.XSLT(
        etree.parse(xsl_path),
        access_control=etree.XSLTAccessControl.DENY_ALL,
    )
    try:
        transformed_dom = xsl_transform(xml_dom)
        return transformed_dom
    except Exception as err:
        logger.error(err)
        for xsl_error in xsl_transform.error_log:
            logger.error(xsl_error)
        if not recover:
            raise
        return ""


def serve_any_file(
    request, file_to_serve, public=False, hide_name=False, path_parts=()
):
    # TODO: should rename to serve_file and the latter to serve_article_file
    # Or removed
    file_path = os.path.join(
        settings.BASE_DIR,
        "files",
        *(str(part) for part in path_parts),
        str(file_to_serve.uuid_filename),
    )
    try:
        return serve_file_to_browser(
            file_path,
            file_to_serve,
            public=public,
            hide_name=hide_name,
        )
    except IOError:
        messages.add_message(
            request, messages.ERROR, "File not found. {0}".format(file_path)
        )
        raise Http404


def serve_file(request, file_to_serve, article, public=False, hide_name=False):
    """Serve a file to the user using a StreamingHttpResponse.

    :param request: the active request
    :param file_to_serve: the file object to retrieve and serve
    :param article: the associated article
    :param public: boolean
    :param hide_name: boolean
    :return: a StreamingHttpResponse object with the requested file or an HttpResponseRedirect if there is an IO or
    permission error
    """
    path_parts = ("articles", article.pk)
    return serve_any_file(
        request, file_to_serve, public, hide_name=hide_name, path_parts=path_parts
    )


# MS: I disabled cache control here. When replacing a file, we keep the same
# URL, which leads to browsers wrongly serving the old cached version.
# @cache_control(max_age=600)
def serve_file_to_browser(file_path, file_to_serve, public=False, hide_name=False):
    """Stream a file to the browser in a safe way

    :param file_path: the path on disk to the file
    :param file_to_serve: the core.models.File object to serve
    :param public: boolean
    :param hide_name: boolean
    :return: HttpStreamingResponse object
    """
    # stream the response to the browser
    # we use the UUID filename to avoid any security risks of putting user content in headers
    # we set a chunk size of 8192 so that the entire file isn't loaded into memory if it's large
    filename, extension = os.path.splitext(file_to_serve.original_filename)

    if file_to_serve.mime_type in IMAGE_MIMETYPES:
        response = HttpResponse(
            FileWrapper(open(file_path, "rb"), 8192),
            content_type=file_to_serve.mime_type,
        )
        patch_cache_control(response, max_age=600)
    else:
        response = StreamingHttpResponse(
            FileWrapper(open(file_path, "rb"), 8192),
            content_type=file_to_serve.mime_type,
        )

    response["Content-Length"] = os.path.getsize(file_path)
    if public:
        response["Content-Disposition"] = 'attachment; filename="{0}"'.format(
            file_to_serve.public_download_name()
        )
    elif hide_name:
        response["Content-Disposition"] = 'attachment; filename="{0}"'.format(
            file_to_serve.uuid_filename,
        )
    else:
        response["Content-Disposition"] = 'attachment; filename="{0}{1}"'.format(
            slugify(filename), extension
        )

    return response


def serve_pdf_galley_to_browser(request, file, article):
    """
    Serves a file to the browser so that it displays in the browser.
    :param request: HttpRequest object
    :param file: File object
    :param article: Article object
    :return: HttpResponse
    """
    file_path = os.path.join(
        settings.BASE_DIR, "files", "articles", str(article.id), str(file.uuid_filename)
    )

    try:
        response = HttpResponse(
            FileWrapper(open(file_path, "rb")), content_type=file.mime_type
        )
        return response
    except IOError:
        messages.add_message(request, messages.ERROR, "File not found.")
        raise Http404


def delete_file(article_object, file_object):
    """Deletes a file. Note: the actual file is not deleted, this just removes the association of the file with an
    article.

    :param article_object: the article associated with the file
    :param file_object: the file object to delete
    :return: None
    """
    if article_object.manuscript_files.filter(id=file_object.id).exists():
        article_object.manuscript_files.remove(file_object)
    else:
        article_object.data_figure_files.remove(file_object)


def replace_file(
    article_to_replace,
    file_to_replace,
    new_file,
    copyedit=None,
    galley=None,
    retain_old_label=True,
):
    """Replaces an existing file with a new record

    :param article_to_replace: the article in which we replace the file
    :param file_to_replace: the file to be replaces
    :param new_file: the new file model
    :param copyedit: a CopyeditAssignment object
    :return: the new file model object
    """
    from core import models

    if not copyedit:
        if file_to_replace in article_to_replace.manuscript_files.all():
            article_to_replace.manuscript_files.remove(file_to_replace)

            # reload the new file to avoid conflicts with raw SQL due to materialized path tree structure
            new_file = get_object_or_404(models.File, pk=new_file.pk)
            new_file.parent = file_to_replace

            new_file.save()
            article_to_replace.manuscript_files.add(new_file)

        elif file_to_replace in article_to_replace.data_figure_files.all():
            article_to_replace.data_figure_files.remove(file_to_replace)

            # reload the new file to avoid conflicts with raw SQL due to materialized path tree structure
            new_file = get_object_or_404(models.File, pk=new_file.pk)
            new_file.parent = file_to_replace
            new_file.save()
            article_to_replace.data_figure_files.add(new_file)

        else:
            new_file = get_object_or_404(models.File, pk=new_file.pk)
            new_file.parent = file_to_replace
            new_file.save()
    else:
        if file_to_replace in copyedit.copyeditor_files.all():
            copyedit.copyeditor_files.remove(file_to_replace)

            # reload the new file to avoid conflicts with raw SQL du to materialized path tree structure
            new_file = get_object_or_404(models.File, pk=new_file.pk)
            new_file.parent = file_to_replace
            new_file.save()
            copyedit.copyeditor_files.add(new_file)

    if retain_old_label:
        new_file.label = file_to_replace.label

    return new_file


def create_file_history_object(file_to_replace):
    file_history_dict = {
        "mime_type": file_to_replace.mime_type,
        "original_filename": file_to_replace.original_filename,
        "uuid_filename": file_to_replace.uuid_filename,
        "label": file_to_replace.label,
        "description": file_to_replace.description,
        "sequence": file_to_replace.sequence,
        "owner": file_to_replace.owner,
        "privacy": file_to_replace.privacy,
        "history_seq": file_to_replace.next_history_seq(),
    }

    from core import models

    new_file = models.FileHistory.objects.create(**file_history_dict)

    file_to_replace.history.add(new_file)


def overwrite_file(uploaded_file, file_to_replace, path_parts=()):
    create_file_history_object(file_to_replace)
    original_filename = str(uploaded_file.name)

    # N.B. os.path.splitext[1] always returns the final file extension, even in a multi-dotted (.txt.html etc.) input
    filename = str(uuid4()) + str(os.path.splitext(original_filename)[1])
    if isinstance(path_parts, str):
        folder_structure = path_parts
    else:
        folder_structure = os.path.join(
            settings.BASE_DIR, "files", *(str(part) for part in path_parts)
        )

    save_file_to_disk(uploaded_file, filename, folder_structure)

    file_to_replace.uuid_filename = filename
    file_to_replace.original_filename = original_filename
    file_to_replace.mime_type = guess_mime(filename)

    file_to_replace.save()

    return file_to_replace


def reinstate_historic_file(article, current_file, file_history):
    create_file_history_object(current_file)

    file_history_dict = {
        "mime_type": file_history.mime_type,
        "original_filename": file_history.original_filename,
        "uuid_filename": file_history.uuid_filename,
        "label": file_history.label,
        "description": file_history.description,
        "sequence": file_history.sequence,
        "owner": file_history.owner,
        "privacy": file_history.privacy,
        "history_seq": file_history.history_seq,
    }

    for attr, value in file_history_dict.items():
        setattr(current_file, attr, value)

    current_file.save()


def serve_journal_cover(request, file_to_serve):
    """Serve a file to the user using a StreamingHttpResponse.

    :param request: the active request
    :param file_to_serve: the file object to retrieve and serve
    :return: a StreamingHttpResponse object with the requested file or an HttpResponseRedirect if there is an IO or
    permission error
    """

    file_path = os.path.join(
        settings.BASE_DIR,
        "files",
        "journals",
        str(request.journal.id),
        str(file_to_serve.uuid_filename),
    )

    try:
        response = serve_file_to_browser(file_path, file_to_serve)
        return response
    except IOError:
        messages.add_message(
            request, messages.ERROR, "File not found. {0}".format(file_path)
        )
        return HttpResponseRedirect(request.META.get("HTTP_REFERER"))


def serve_press_cover(request, file_to_serve):
    """Serve a file to the user using a StreamingHttpResponse.

    :param request: the active request
    :param file_to_serve: the file to serve
    :return: a StreamingHttpResponse object with the requested file or an HttpResponseRedirect if there is an IO or
    permission error
    """

    file_path = os.path.join(
        settings.BASE_DIR, "files", "press", str(file_to_serve.uuid_filename)
    )

    try:
        response = serve_file_to_browser(file_path, file_to_serve)
        return response
    except IOError:
        messages.add_message(
            request, messages.ERROR, "File not found. {0}".format(file_path)
        )
        return HttpResponseRedirect(request.META.get("HTTP_REFERER"))


def save_file_to_journal(
    request, file_to_handle, label, description, xslt=False, public=False
):
    original_filename = str(file_to_handle.name)

    # N.B. os.path.splitext[1] always returns the final file extension, even in a multi-dotted (.txt.html etc.) input
    if xslt:
        filename = "journal.xslt"
    else:
        filename = str(uuid4()) + str(os.path.splitext(original_filename)[1])

    folder_structure = os.path.join(
        settings.BASE_DIR, "files", "journals", str(request.journal.id)
    )

    save_file_to_disk(file_to_handle, filename, folder_structure)

    file_mime = guess_mime(filename)

    from core import models

    new_file = models.File.objects.create(
        mime_type=file_mime,
        original_filename=original_filename,
        uuid_filename=filename,
        label=label,
        description=description,
        owner=request.user,
        is_galley=False,
        privacy="public" if public else "owner",
    )

    return new_file


def save_file(request, file_to_handle, label=None, public=False, path_parts=()):
    original_filename = str(file_to_handle.name)
    filename = str(uuid4()) + str(os.path.splitext(original_filename)[1])
    folder_structure = os.path.join(
        settings.BASE_DIR,
        "files",
        *(str(part) for part in path_parts),
    )

    save_file_to_disk(file_to_handle, filename, folder_structure)
    file_mime = guess_mime(filename)

    from core import models

    new_file = models.File.objects.create(
        mime_type=file_mime,
        original_filename=original_filename,
        uuid_filename=filename,
        label=label,
        owner=request.user,
        privacy="public" if public else "owner",
    )

    return new_file


def unlink_journal_file(request, file=None, xslt=False):
    if xslt:
        filename = "journal.xslt"
    else:
        filename = file.uuid_filename

    full_path = os.path.join(
        settings.BASE_DIR, "files", "journals", str(request.journal.id), filename
    )

    if os.path.isfile(full_path):
        os.unlink(full_path)


def save_file_to_press(request, file_to_handle, label, description, public=False):
    original_filename = str(file_to_handle.name)

    # N.B. os.path.splitext[1] always returns the final file extension, even in a multi-dotted (.txt.html etc.) input
    filename = str(uuid4()) + str(os.path.splitext(original_filename)[1])
    folder_structure = os.path.join(settings.BASE_DIR, "files", "press")

    save_file_to_disk(file_to_handle, filename, folder_structure)

    file_mime = guess_mime(filename)

    from core import models

    new_file = models.File.objects.create(
        mime_type=file_mime,
        original_filename=original_filename,
        uuid_filename=filename,
        label=label,
        description=description,
        owner=request.user,
        is_galley=False,
        privacy="public" if public else "owner",
    )

    return new_file


def save_file_to_temp(file_to_handle):
    original_filename = str(file_to_handle.name)
    filename = str(uuid4()) + str(os.path.splitext(original_filename)[1])
    folder_structure = os.path.join(settings.BASE_DIR, "files", "temp")
    save_file_to_disk(file_to_handle, filename, folder_structure)

    return [filename, os.path.join(folder_structure, filename)]


def get_temp_file_path_from_name(filename):
    return os.path.join(settings.BASE_DIR, "files", "temp", filename)


def file_parents(file):
    """
    Returns an ordered list of file parents
    :param file: a File object
    :return: a list of File objects
    """
    if not file.parent:
        return []

    if file.parent:
        files = []
        parent = file.parent

        while parent:
            files.append(parent)
            if parent.parent:
                parent = parent
            else:
                parent = None

        return files


def file_children(file):
    from core import models

    children = models.File.objects.filter(parent=file)
    return children


def zip_article_files(files, article_folders=False):
    """
    Zips up files that are related to an article.
    :param files: A list or queryset of File objects that have article_ids
    :param article_folders: Boolean, if true splits files into folders with
    article name.
    :return: strings path of the zip file, zip file name
    """
    file_name = "{0}.zip".format(uuid4())

    # Copy files into a temp dir
    _dir = os.path.join(settings.BASE_DIR, "files/temp", str(uuid4()))
    os.makedirs(_dir, 0o775)

    for file in files:
        if file.article_id:
            if article_folders:
                folder_name = "{id} - {title}".format(
                    id=file.article_id, title=strip_tags(file.article.title)
                )
                article_dir = os.path.join(_dir, folder_name)
                if not os.path.exists(article_dir):
                    os.makedirs(article_dir, 0o775)
                shutil.copy(file.self_article_path(), article_dir)
            else:
                shutil.copy(file.self_article_path(), _dir)

    zip_path = "{dir}.zip".format(dir=_dir)

    shutil.make_archive(_dir, "zip", _dir)
    shutil.rmtree(_dir)
    return zip_path, file_name


def serve_temp_file(file_path, file_name):
    filename, extension = os.path.splitext(file_name)
    mime_type = guess_mime(file_name)

    response = StreamingHttpResponse(
        FileWrapper(open(file_path, "rb"), 8192), content_type=mime_type
    )

    response["Content-Length"] = os.path.getsize(file_path)
    response["Content-Disposition"] = 'attachment; filename="{0}{1}"'.format(
        slugify(filename), extension
    )

    unlink_temp_file(file_path)

    return response


def unlink_temp_file(file_path):
    if os.path.isfile(file_path):
        os.unlink(file_path)


def checksum(file_path):
    hash_md5 = hashlib.md5()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            hash_md5.update(chunk)
    return hash_md5.hexdigest()


def serve_sitemap_file(path_parts):
    file_path = os.path.join(
        settings.BASE_DIR,
        "files",
        "sitemaps",
        *path_parts,
    )
    return StreamingHttpResponse(
        FileWrapper(
            open(file_path, "rb"),
            8192,
        ),
        content_type="application/xml",
    )


def serve_robots_file(journal=None, repository=None):
    base_path = os.path.join(
        settings.BASE_DIR,
        "files",
        "robots",
    )
    if journal:
        file_path = os.path.join(
            base_path,
            "journal_{}_robots.txt".format(journal.code),
        )
    elif repository:
        file_path = os.path.join(
            base_path,
            "repo_{}_robots.txt".format(repository.code),
        )
    else:
        file_path = os.path.join(
            base_path,
            "robots.txt",
        )
    return StreamingHttpResponse(
        FileWrapper(
            open(file_path, "rb"),
            8192,
        ),
        content_type="text/plain",
    )


def copy_preprint_file_to_article(preprint, article, manuscript=True):
    """
    Copies a preprint's latest file over to Manuscript Files for an article.
    """
    from core import models

    if preprint.current_version:
        filename = str(uuid4()) + str(
            os.path.splitext(preprint.current_version.file.original_filename)[1]
        )
        path = copy_file_to_folder(
            preprint.current_version.file.file.path,
            filename,
            article.folder_path(),
        )

        new_file = models.File.objects.create(
            mime_type=file_path_mime(path),
            original_filename=preprint.current_version.file.original_filename,
            uuid_filename=filename,
            label="Manuscript File",
            description="File copied from preprint #{}".format(str(preprint.pk)),
            owner=article.owner,
            is_galley=False,
            article_id=article.pk,
        )

        if manuscript:
            article.manuscript_files.add(new_file)

        return new_file
    return None


def jats_to_text(file_path):
    text = None
    with open(file_path, "r") as f:
        soup = BeautifulSoup(f.read(), "lxml")
        article = soup.find("article")
        if article:
            text = article.findAll(text=True)
        else:
            text = soup.findAll(text=True)

    return " ".join(text)


def html_to_text(file_path):
    text = None
    with open(file_path, "r") as f:
        soup = BeautifulSoup(f.read(), "html.parser")
        body = soup.find("body")
        if body:
            text = body.text
        else:
            text = soup.text

    return text


def pdf_to_text(file_path):
    text = StringIO()
    with open(file_path, "rb") as file_:
        pdf_parser = PDFParser(file_)
        document = PDFDocument(pdf_parser)
        resource_manager = PDFResourceManager()
        converter = TextConverter(resource_manager, text, laparams=LAParams())
        interpreter = PDFPageInterpreter(resource_manager, converter)
        for page in PDFPage.create_pages(document):
            interpreter.process_page(page)

    return text.getvalue()


MIME_TO_TEXT_PARSER = {}
for _mime in XML_MIMETYPES:
    MIME_TO_TEXT_PARSER[_mime] = jats_to_text
for _mime in HTML_MIMETYPES:
    MIME_TO_TEXT_PARSER[_mime] = html_to_text
for _mime in PDF_MIMETYPES:
    MIME_TO_TEXT_PARSER[_mime] = pdf_to_text
