//! Bounded incremental HTTP/1 head and entity-framing parser.

mod framing;
mod head;
mod ingress;
mod store;

pub(crate) use head::IngressRequestKind;
pub(crate) use ingress::{
    IngressValidationControl, IngressValidationTicket, RequestDisposition, ValidatedIngressIo,
};

pub use framing::{
    BodyFramer, BodyFraming, BodyProgress, FramingError, FramingProcessError, MAX_CHUNK_LINE_BYTES,
};
pub use head::{
    ContentType, HeadError, HeadParse, MAX_FIELD_LINE_BYTES, MAX_HEADER_FIELDS,
    MAX_REQUEST_TARGET_BYTES, RequestHead, RequestMethod, RequestTarget, ResponseHead,
    parse_request_head, parse_request_head_with_fields, parse_response_head,
};
pub use store::{PARSER_STORE_BYTES, ParserStore, ParserStoreAllocationError, ParserStoreError};
