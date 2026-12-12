import datetime
import typing

import attr
import jwt
import pydantic

import dl_auth_native.exc as dl_auth_native_exc
from dl_auth_native.project import ProjectGrant
import dl_pydantic


@attr.s(frozen=True)
class Payload:
    user_id: str = attr.ib()
    expires_at: datetime.datetime = attr.ib()
    roles: list[str] = attr.ib(factory=list)
    grant: ProjectGrant | None = attr.ib(default=None, repr=False)


class PayloadSchema(dl_pydantic.BaseModel):
    user_id: str = pydantic.Field(alias="userId")
    exp: int
    roles: list[str] = pydantic.Field(default_factory=list)

    def to_dataclass(self) -> Payload:
        return Payload(
            user_id=self.user_id,
            expires_at=datetime.datetime.fromtimestamp(self.exp, tz=datetime.UTC).replace(tzinfo=None),
            roles=self.roles,
        )


class TokenError(dl_auth_native_exc.BaseError):
    pass


class DecodeError(TokenError):
    pass


class ValidationError(TokenError):
    pass


class DecoderProtocol(typing.Protocol):
    def decode(self, token: str) -> Payload: ...


@attr.s(frozen=True)
class Decoder:
    _key: str = attr.ib(repr=False)
    _algorithms: list[str] = attr.ib()
    _multitenancy_enabled: bool = attr.ib(default=False)

    def decode(self, token: str) -> Payload:
        try:
            raw_payload = jwt.decode(jwt=token, key=self._key, algorithms=self._algorithms)
        except jwt.exceptions.InvalidSignatureError as exc:
            raise DecodeError("Invalid signature") from exc
        except jwt.exceptions.ExpiredSignatureError as exc:
            raise DecodeError("Expired signature") from exc
        except (jwt.exceptions.InvalidTokenError, ValueError, TypeError) as exc:
            raise DecodeError("Invalid token") from exc

        try:
            grant = ProjectGrant.model_validate(raw_payload) if self._multitenancy_enabled else None
            payload = PayloadSchema(**raw_payload).to_dataclass()
        except (pydantic.ValidationError, ValueError, OSError, OverflowError) as exc:
            raise ValidationError("Invalid payload") from exc

        return attr.evolve(payload, grant=grant) if grant else payload


__all__ = [
    "DecodeError",
    "Decoder",
    "DecoderProtocol",
    "Payload",
    "TokenError",
    "ValidationError",
]
