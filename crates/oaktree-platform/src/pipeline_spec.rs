use crate::PlatformError;
use oaktree_core::RepoPath;
use oaktree_crypto::ObjectId;
use oaktree_derive::TreeStager;
use oaktree_storage::SegmentCas;
pub use oaktree_api::pipeline_spec::*;

const LARGEST_PROJECT_FILE: u64 = 1024 * 1024;

pub fn load_project_file(cas: &SegmentCas, tree: Option<&ObjectId>) -> Result<ProjectFile, PlatformError> {
    let stager = TreeStager::new(cas);
    let Some(file) = stager.file_at(tree, &RepoPath::new(PROJECT_FILE)?)? else {
        return Ok(ProjectFile::default());
    };
    if file.size > LARGEST_PROJECT_FILE {
        return Err(PlatformError::Validation(format!("{PROJECT_FILE} is too large")));
    }
    let bytes = stager.blob_bytes(&file.blob_id)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| PlatformError::Validation(format!("{PROJECT_FILE} is not text")))?;
    Ok(ProjectFile::parse(&text)?)
}
