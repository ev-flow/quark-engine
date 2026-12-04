# -*- coding: utf-8 -*-
# This file is part of Quark-Engine - https://github.com/quark-engine/quark-engine
# See the file 'LICENSE' for copying permission.

import struct
import unittest
import zipfile
from os import PathLike
from pathlib import Path

import pytest
from quark.core.axmlreader import AxmlReader, ResValue
from quark.core.axmlreader.python import PythonImp


def extractManifest(samplePath: PathLike) -> str:
    folder = Path(samplePath).parent

    with zipfile.ZipFile(samplePath) as apk:
        apk.extract("AndroidManifest.xml", path=folder)

    return str(folder / "AndroidManifest.xml")


@pytest.fixture(scope="session",
                params=(
                    AxmlReader,
                    PythonImp
                ),
                ids=("Rz/R2-based Implementation",
                     "Python-based Implementation"))
def AxmlReaderImp(request):
    axmlReaderImp = request.param
    yield axmlReaderImp


@pytest.fixture(scope="session")
def MANIFEST_PATH_14d9f(SAMPLE_PATH_14d9f):
    return extractManifest(SAMPLE_PATH_14d9f)


@pytest.fixture(scope="session")
def MANIFEST_PATH_pivaa(SAMPLE_PATH_pivaa):
    return extractManifest(SAMPLE_PATH_pivaa)


class TestAxmlReader:
    @staticmethod
    def testIter(AxmlReaderImp, MANIFEST_PATH_14d9f) -> None:
        with AxmlReaderImp(MANIFEST_PATH_14d9f) as axmlReader:
            expectedTag = {
                "Address": 3728,
                "Type": 256,
                "Prefix": 9,
                "Uri": 10,
            }

            tag = next(iter(axmlReader))

            helper = unittest.TestCase()
            helper.assertDictEqual(tag, expectedTag)

    @staticmethod
    def testClose(MANIFEST_PATH_14d9f):
        with PythonImp(MANIFEST_PATH_14d9f) as axmlReader:
            assert axmlReader._file.closed is False
        assert axmlReader._file.closed is True

    @staticmethod
    def testFileSize(AxmlReaderImp, MANIFEST_PATH_14d9f):
        with AxmlReaderImp(MANIFEST_PATH_14d9f) as axmlReader:
            assert axmlReader.file_size == 7676

    @staticmethod
    def testAxmlSize(AxmlReaderImp, MANIFEST_PATH_14d9f):
        with AxmlReaderImp(MANIFEST_PATH_14d9f) as axmlReader:
            assert axmlReader.axml_size == 7676

    @staticmethod
    def testGetStringFromUtf16Apk(AxmlReaderImp, MANIFEST_PATH_14d9f):
        with AxmlReaderImp(MANIFEST_PATH_14d9f) as axmlReader:
            assert axmlReader.get_string(13) == "manifest"

    @staticmethod
    def testGetStringFromUtf8Apk(AxmlReaderImp, MANIFEST_PATH_pivaa):
        with AxmlReaderImp(MANIFEST_PATH_pivaa) as axmlReader:
            assert axmlReader.get_string(58) == "manifest"

    @staticmethod
    def testGetAttributes(AxmlReaderImp, MANIFEST_PATH_14d9f):
        with AxmlReaderImp(MANIFEST_PATH_14d9f) as axmlReader:
            manifestTag = list(axmlReader)[1]

            expectedAttributes = [
                ResValue(namespace=10, name=0, value=-1, type=16, data=1),
                ResValue(namespace=10, name=1, value=15, type=3, data=15),
                ResValue(namespace=-1, name=12, value=14, type=3, data=14),
            ]

            attributes = axmlReader.get_attributes(manifestTag)

            for expectedAttrib, attrib in zip(expectedAttributes, attributes):
                assert expectedAttrib == attrib

    @staticmethod
    def testGetXmlTree(AxmlReaderImp, MANIFEST_PATH_14d9f):
        with AxmlReaderImp(MANIFEST_PATH_14d9f) as axmlReader:
            xml = axmlReader.get_xml_tree()
            manifestLabel = xml.getroot()
            assert len(manifestLabel.findall("uses-sdk")) == 1
            assert len(manifestLabel.findall("application")) == 1
            assert len(manifestLabel.findall("uses-permission")) == 29


def buildObfuscatedManifest(strings: list[str], isUtf8: bool) -> bytes:
    """
    Build a binary XML with one manifest tag. The tag has one attribute
     without a name and a namespace, like the obfuscated manifest in #544.
     The resource map gives the resource ID of android:name to the attribute.

    :param strings: strings in the string pool. The first one is the name of
     the attribute, the second one is the name of the tag, and the third one
     is the value of the attribute.
    :param isUtf8: True to encode the string pool with UTF-8, False to encode
     it with UTF-16
    :return: the content of the binary XML
    """

    def encodeUtf8Length(length: int) -> bytes:
        if length > 0x7F:
            return bytes([(length >> 8) | 0x80, length & 0xFF])
        return bytes([length])

    stringData = b""
    stringOffsets = []
    for string in strings:
        stringOffsets.append(len(stringData))
        if isUtf8:
            encoded = string.encode("utf-8")
            stringData += encodeUtf8Length(len(string))
            stringData += encodeUtf8Length(len(encoded))
            stringData += encoded + b"\x00"
        else:
            encoded = string.encode("utf-16-le")
            stringData += struct.pack("<H", len(encoded) // 2)
            stringData += encoded + b"\x00\x00"
    stringData += b"\x00" * (-len(stringData) % 4)

    stringsStart = 28 + 4 * len(strings)
    stringPool = struct.pack(
        "<HHIIIII",
        0x0001,
        28,
        stringsStart + len(stringData),
        len(strings),
        0,
        0x100 if isUtf8 else 0,
        stringsStart,
    )
    stringPool += struct.pack("<I", 0)
    stringPool += struct.pack(f"<{len(strings)}I", *stringOffsets)
    stringPool += stringData

    resourceMap = struct.pack("<HHII", 0x0180, 8, 12, 0x01010003)

    attribute = struct.pack("<iiiHBBi", -1, 0, 2, 8, 0, 0x03, 2)
    startTag = struct.pack("<HHIIi", 0x0102, 16, 36 + len(attribute), 1, -1)
    startTag += struct.pack("<iiHHHHHH", -1, 1, 20, 20, 1, 0, 0, 0)
    startTag += attribute

    endTag = struct.pack("<HHIIiii", 0x0103, 16, 24, 1, -1, -1, 1)

    body = stringPool + resourceMap + startTag + endTag
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


@pytest.fixture(params=(True, False), ids=("UTF-8", "UTF-16"))
def obfuscatedManifest(request, tmp_path):
    strings = ["", "manifest", "com.example.Ação" + "a" * 200]
    manifestPath = tmp_path / "AndroidManifest.xml"
    manifestPath.write_bytes(buildObfuscatedManifest(strings, request.param))
    return str(manifestPath), strings


class TestPythonImpWithObfuscatedManifest:
    @staticmethod
    def testGetStringWithNonAsciiCharacters(obfuscatedManifest):
        manifestPath, strings = obfuscatedManifest

        with PythonImp(manifestPath) as axmlReader:
            assert axmlReader.get_string(1) == "manifest"
            assert axmlReader.get_string(2) == strings[2]

    @staticmethod
    def testGetXmlTreeWithAttributeNameRemoved(obfuscatedManifest):
        manifestPath, strings = obfuscatedManifest

        with PythonImp(manifestPath) as axmlReader:
            manifestLabel = axmlReader.get_xml_tree().getroot()

            assert manifestLabel.attrib == {
                "{http://schemas.android.com/apk/res/android}name": strings[2]
            }
