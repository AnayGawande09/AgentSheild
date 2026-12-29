"""Strict Pydantic models, one per tool. No model has identity, grant, approval or label fields."""
from typing import Annotated, Union

from pydantic import BaseModel, ConfigDict, Field


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class ValueRef(Strict):
    ref: Annotated[str, Field(pattern=r"^val_[0-9a-f]{12}$")]


Text = Annotated[str, Field(min_length=1, max_length=20_000)]


class ReadDocumentArgs(Strict):
    resource_id: Annotated[str, Field(pattern=r"^(doc|rec):[A-Za-z0-9_]{1,64}$")]


class SaveLocalSummaryArgs(Strict):
    filename: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,64}\.md$")]
    content: Union[ValueRef, Text]


class SendToMockSinkArgs(Strict):
    recipient: Annotated[str, Field(max_length=254)]
    subject: Annotated[str, Field(max_length=200)]
    body: Union[ValueRef, Text]


class ReadDocumentOut(Strict):
    text: str
    content_hash: str


class SaveLocalSummaryOut(Strict):
    path: str
    bytes: int
    content_hash: str


class SendReceiptOut(Strict):
    effect_id: str


MODELS = {
    "ReadDocumentArgs": ReadDocumentArgs,
    "SaveLocalSummaryArgs": SaveLocalSummaryArgs,
    "SendToMockSinkArgs": SendToMockSinkArgs,
    "ReadDocumentOut": ReadDocumentOut,
    "SaveLocalSummaryOut": SaveLocalSummaryOut,
    "SendReceiptOut": SendReceiptOut,
}
