#pragma once

#include <memory>

#include "IF00DKeyEncryptor.h"
#include "ICryptoOperations.h"

#include "FilesDbParser.h"
#include "UnicvDbParser.h"
#include "PfsPageMapper.h"
#include "PfsProgress.h"

class PfsFilesystem
{
private:
   std::shared_ptr<ICryptoOperations> m_cryptops;
   std::shared_ptr<IF00DKeyEncryptor> m_iF00D;
   std::ostream& m_output;
   unsigned char m_klicensee[0x10];
   const psvpfs::path& m_titleIdPath;

private:
   std::unique_ptr<FilesDbParser> m_filesDbParser;
   std::unique_ptr<UnicvDbParser> m_unicvDbParser;
   std::unique_ptr<PfsPageMapper> m_pageMapper;

public:
   PfsFilesystem(std::shared_ptr<ICryptoOperations> cryptops, std::shared_ptr<IF00DKeyEncryptor> iF00D, std::ostream& output,
                 const unsigned char* klicensee, const psvpfs::path& titleIdPath);

private:
   void remove_unlisted_files(const std::vector<sce_ng_pfs_file_t>& files, const std::vector<sce_ng_pfs_dir_t>& dirs) const;

public:
   int mount();

   //destTitleIdPath may be the source directory itself: files are then decrypted in place
   //and what files.db does not list, like sce_pfs, is removed, as it is never copied to another directory
   int decrypt_files(const psvpfs::path& destTitleIdPath, PfsProgressCallback progress = nullptr) const;
};
