"""
Dataset Collection Script

Collects malware samples from public repositories for research purposes.
Uses VirusTotal API, MalwareBazaar, and other sources.

WARNING: Only for research purposes in controlled environments!
"""

import requests
import hashlib
import json
import time
from pathlib import Path
import logging
from datetime import datetime
import os

logging.basicConfig(
    level=logging.INFO,
    format='[%(asctime)s] %(levelname)s: %(message)s'
)
logger = logging.getLogger(__name__)


class DatasetCollector:
    """Collects malware samples for research"""
    
    def __init__(self, output_dir='./samples', vt_api_key=None):
        """
        Initialize collector
        
        Args:
            output_dir: Directory to store samples
            vt_api_key: VirusTotal API key (optional)
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        
        self.malware_dir = self.output_dir / 'malware'
        self.benign_dir = self.output_dir / 'benign'
        self.malware_dir.mkdir(exist_ok=True)
        self.benign_dir.mkdir(exist_ok=True)
        
        self.vt_api_key = vt_api_key or os.getenv('VT_API_KEY')
        self.metadata = []
        
    def collect_from_malwarebazaar(self, limit=100, signature='ProcessHollowing'):
        """
        Collect samples from MalwareBazaar
        
        Args:
            limit: Maximum number of samples
            signature: Malware signature to search for
        """
        logger.info(f"Collecting from MalwareBazaar (signature: {signature})")
        
        url = "https://mb-api.abuse.ch/api/v1/"
        
        data = {
            'query': 'get_sigcheck',
            'signature': signature,
            'limit': limit
        }
        
        try:
            response = requests.post(url, data=data, timeout=30)
            result = response.json()
            
            if result['query_status'] == 'ok':
                samples = result.get('data', [])
                logger.info(f"Found {len(samples)} samples")
                
                for sample in samples:
                    self._download_malwarebazaar_sample(sample)
                    time.sleep(1)  # Rate limiting
            else:
                logger.warning(f"Query failed: {result.get('query_status')}")
                
        except Exception as e:
            logger.error(f"Error collecting from MalwareBazaar: {e}")
    
    def _download_malwarebazaar_sample(self, sample_info):
        """Download a single sample from MalwareBazaar"""
        sha256 = sample_info.get('sha256_hash')
        if not sha256:
            return
        
        logger.info(f"Downloading {sha256}")
        
        url = "https://mb-api.abuse.ch/api/v1/"
        data = {
            'query': 'get_file',
            'sha256_hash': sha256
        }
        
        try:
            response = requests.post(url, data=data, timeout=60)
            
            if response.status_code == 200:
                # Save sample
                sample_path = self.malware_dir / f"{sha256}.bin"
                with open(sample_path, 'wb') as f:
                    f.write(response.content)
                
                # Save metadata
                metadata = {
                    'sha256': sha256,
                    'source': 'malwarebazaar',
                    'filename': sample_info.get('file_name'),
                    'signature': sample_info.get('signature'),
                    'file_type': sample_info.get('file_type'),
                    'first_seen': sample_info.get('first_seen'),
                    'label': 'malicious',
                    'technique': 'process_hollowing'
                }
                self.metadata.append(metadata)
                
                logger.info(f"Downloaded: {sample_path}")
            else:
                logger.warning(f"Failed to download {sha256}: {response.status_code}")
                
        except Exception as e:
            logger.error(f"Error downloading {sha256}: {e}")
    
    def collect_from_virustotal(self, search_query='tag:process-hollowing', limit=50):
        """
        Search and collect samples from VirusTotal
        
        Args:
            search_query: VT Intelligence search query
            limit: Maximum samples
        """
        if not self.vt_api_key:
            logger.warning("VirusTotal API key not provided, skipping")
            return
        
        logger.info(f"Searching VirusTotal: {search_query}")
        
        headers = {
            'x-apikey': self.vt_api_key
        }
        
        url = f"https://www.virustotal.com/api/v3/intelligence/search"
        params = {
            'query': search_query,
            'limit': limit
        }
        
        try:
            response = requests.get(url, headers=headers, params=params, timeout=30)
            
            if response.status_code == 200:
                data = response.json()
                samples = data.get('data', [])
                logger.info(f"Found {len(samples)} samples")
                
                for sample in samples:
                    sha256 = sample['id']
                    self._download_virustotal_sample(sha256, headers)
                    time.sleep(15)  # VT API rate limit
            else:
                logger.error(f"VT API error: {response.status_code}")
                
        except Exception as e:
            logger.error(f"Error with VirusTotal: {e}")
    
    def _download_virustotal_sample(self, sha256, headers):
        """Download sample from VirusTotal"""
        logger.info(f"Downloading from VT: {sha256}")
        
        url = f"https://www.virustotal.com/api/v3/files/{sha256}/download"
        
        try:
            response = requests.get(url, headers=headers, timeout=60)
            
            if response.status_code == 200:
                sample_path = self.malware_dir / f"{sha256}.bin"
                with open(sample_path, 'wb') as f:
                    f.write(response.content)
                
                metadata = {
                    'sha256': sha256,
                    'source': 'virustotal',
                    'label': 'malicious',
                    'technique': 'process_hollowing'
                }
                self.metadata.append(metadata)
                
                logger.info(f"Downloaded: {sample_path}")
            else:
                logger.warning(f"Failed to download from VT: {response.status_code}")
                
        except Exception as e:
            logger.error(f"Error downloading from VT: {e}")
    
    def collect_benign_samples(self, system_dirs=None):
        """
        Collect benign samples from system directories
        
        Args:
            system_dirs: List of directories to scan (default: common app dirs)
        """
        if system_dirs is None:
            # Default common application directories
            system_dirs = [
                '/usr/bin',
                '/usr/local/bin',
                '/bin',
                'C:\\Windows\\System32',
                'C:\\Program Files',
                'C:\\Program Files (x86)'
            ]
        
        logger.info("Collecting benign samples from system directories")
        
        count = 0
        for dir_path in system_dirs:
            dir_path = Path(dir_path)
            if not dir_path.exists():
                continue
            
            logger.info(f"Scanning: {dir_path}")
            
            try:
                for file_path in dir_path.iterdir():
                    if file_path.is_file() and file_path.suffix in ['.exe', '.dll', '.so', '']:
                        self._copy_benign_sample(file_path)
                        count += 1
                        
                        if count >= 1000:  # Limit benign samples
                            logger.info("Reached benign sample limit")
                            return
                            
            except PermissionError:
                logger.warning(f"Permission denied: {dir_path}")
                continue
            except Exception as e:
                logger.error(f"Error scanning {dir_path}: {e}")
                continue
        
        logger.info(f"Collected {count} benign samples")
    
    def _copy_benign_sample(self, file_path):
        """Copy a benign sample to dataset"""
        try:
            # Calculate hash
            sha256 = self._calculate_sha256(file_path)
            
            # Copy file
            dest_path = self.benign_dir / f"{sha256}.bin"
            if dest_path.exists():
                return  # Already collected
            
            with open(file_path, 'rb') as src, open(dest_path, 'wb') as dst:
                dst.write(src.read())
            
            # Save metadata
            metadata = {
                'sha256': sha256,
                'source': 'system',
                'filename': file_path.name,
                'original_path': str(file_path),
                'label': 'benign'
            }
            self.metadata.append(metadata)
            
        except Exception as e:
            logger.error(f"Error copying {file_path}: {e}")
    
    def _calculate_sha256(self, file_path):
        """Calculate SHA256 hash of file"""
        sha256 = hashlib.sha256()
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(4096), b''):
                sha256.update(chunk)
        return sha256.hexdigest()
    
    def save_metadata(self):
        """Save dataset metadata"""
        metadata_path = self.output_dir / 'metadata.json'
        
        with open(metadata_path, 'w') as f:
            json.dump(self.metadata, f, indent=2)
        
        logger.info(f"Saved metadata: {metadata_path}")
        
        # Create labels file for training
        labels_path = self.output_dir / 'labels.csv'
        with open(labels_path, 'w') as f:
            f.write("sha256,label,technique,source\n")
            for item in self.metadata:
                f.write(f"{item['sha256']},{item['label']},"
                       f"{item.get('technique', 'none')},{item['source']}\n")
        
        logger.info(f"Saved labels: {labels_path}")
    
    def print_statistics(self):
        """Print dataset statistics"""
        malicious = sum(1 for m in self.metadata if m['label'] == 'malicious')
        benign = sum(1 for m in self.metadata if m['label'] == 'benign')
        
        logger.info(f"\n=== Dataset Statistics ===")
        logger.info(f"Total samples: {len(self.metadata)}")
        logger.info(f"Malicious: {malicious}")
        logger.info(f"Benign: {benign}")
        logger.info(f"Output directory: {self.output_dir}")


def main():
    """Main collection pipeline"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Collect malware dataset')
    parser.add_argument('--output-dir', default='./samples', help='Output directory')
    parser.add_argument('--vt-api-key', help='VirusTotal API key')
    parser.add_argument('--malware-limit', type=int, default=500, help='Max malware samples')
    parser.add_argument('--benign-limit', type=int, default=1000, help='Max benign samples')
    parser.add_argument('--skip-malware', action='store_true', help='Skip malware collection')
    parser.add_argument('--skip-benign', action='store_true', help='Skip benign collection')
    args = parser.parse_args()
    
    collector = DatasetCollector(args.output_dir, args.vt_api_key)
    
    # Collect malware
    if not args.skip_malware:
        logger.info("Collecting malware samples...")
        collector.collect_from_malwarebazaar(limit=args.malware_limit)
        
        if args.vt_api_key:
            collector.collect_from_virustotal(limit=min(50, args.malware_limit))
    
    # Collect benign
    if not args.skip_benign:
        logger.info("Collecting benign samples...")
        collector.collect_benign_samples()
    
    # Save metadata
    collector.save_metadata()
    collector.print_statistics()
    
    logger.info("\nCollection complete!")
    logger.info("IMPORTANT: Handle malware samples safely in isolated environment!")


if __name__ == '__main__':
    main()
