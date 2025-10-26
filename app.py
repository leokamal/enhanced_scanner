from flask import Flask, render_template, request, jsonify, session, send_file
import json
import os
import uuid
from datetime import datetime
from scanner.enhanced_scanner import EnhancedWebSecurityScanner
import threading
import warnings

# Suppress SSL warnings
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)
app.secret_key = 'security-scanner-secret-key-2025'
app.config['UPLOAD_FOLDER'] = 'reports'

# Créer le dossier des rapports s'il n'existe pas
if not os.path.exists(app.config['UPLOAD_FOLDER']):
    os.makedirs(app.config['UPLOAD_FOLDER'])

# Stockage des scans en cours (en mémoire)
active_scans = {}

# Load existing reports into active_scans on startup
def load_existing_reports():
    """Load existing scan reports from the reports folder"""
    if not os.path.exists(app.config['UPLOAD_FOLDER']):
        print("Reports folder does not exist")
        return
    
    try:
        count = 0
        for filename in os.listdir(app.config['UPLOAD_FOLDER']):
            if filename.startswith('scan_') and filename.endswith('.json'):
                try:
                    filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
                    
                    # Extract scan_id and timestamp from filename
                    # Format: scan_{uuid}_{date}_{time}.json
                    # Example: scan_222709ca-416d-4c3b-9d7f-90dbc447e167_20251026_001644.json
                    parts = filename.replace('scan_', '').replace('.json', '').split('_')
                    scan_id = '_'.join(parts[:-2])  # Everything except last 2 parts (date and time)
                    timestamp = '_'.join(parts[-2:])  # Last 2 parts (date and time)
                    print(f"Loading report: {filename}, scan_id: {scan_id}")
                    
                    with open(filepath, 'r', encoding='utf-8') as f:
                        report_data = json.load(f)
                    
                    summary = report_data.get('summary', {})
                    
                    # Extract start_time from report scan_date
                    start_time = report_data.get('scan_date')
                    if not start_time:
                        # Fallback to summary scan_date
                        start_time = summary.get('scan_date')
                    if not start_time:
                        # Last fallback: parse from filename
                        try:
                            date_str = timestamp.replace('_', ' ')
                            start_time = datetime.strptime(date_str, '%Y%m%d %H%M%S').isoformat()
                        except:
                            start_time = datetime.now().isoformat()
                    
                    # Add to active_scans
                    active_scans[scan_id] = {
                        'status': 'completed',
                        'target': report_data.get('target', 'Unknown'),
                        'scan_type': 'full',  # Default, could be stored in report
                        'start_time': start_time,
                        'end_time': start_time,  # Approximate
                        'progress': 100,
                        'current_phase': 'Scan completed',
                        'vulnerability_count': summary.get('total_vulnerabilities', 0),
                        'risk_level': summary.get('risk_level', 'UNKNOWN'),
                        'report_file': filename,
                        'summary': summary
                    }
                    count += 1
                    
                except Exception as e:
                    print(f"Error loading report {filename}: {e}")
                    continue
        
        print(f"Successfully loaded {count} scan reports")
                    
    except Exception as e:
        print(f"Error loading existing reports: {e}")

# Load existing reports on startup
load_existing_reports()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/scan')
def scan_page():
    return render_template('scan.html')

@app.route('/history')
def history_page():
    return render_template('history.html')

@app.route('/results.html')
def results_page():
    return render_template('results.html')

@app.route('/api/scan', methods=['POST'])
def start_scan():
    try:
        data = request.json
        target = data.get('target')
        scan_type = data.get('scan_type', 'full')
        max_depth = int(data.get('max_depth', 2))
        max_threads = int(data.get('max_threads', 10))
        
        if not target:
            return jsonify({'error': 'Target URL is required'}), 400
        
        # Validate scan parameters
        if max_depth < 1 or max_depth > 5:
            return jsonify({'error': 'Max depth must be between 1 and 5'}), 400
        
        if max_threads < 1 or max_threads > 50:
            return jsonify({'error': 'Max threads must be between 1 and 50'}), 400
        
        if scan_type not in ['full', 'passive', 'sqli', 'xss', 'sensitive']:
            return jsonify({'error': 'Invalid scan type. Must be: full, passive, sqli, xss, or sensitive'}), 400
        
        # Normalize target URL
        if not target.startswith(('http://', 'https://')):
            target = 'https://' + target
        
        # Générer un ID unique pour ce scan
        scan_id = str(uuid.uuid4())
        
        # Stocker les informations du scan AVANT de démarrer le thread
        active_scans[scan_id] = {
            'status': 'initializing',
            'target': target,
            'scan_type': scan_type,
            'start_time': datetime.now().isoformat(),
            'progress': 0,
            'current_phase': 'Preparing scan...',
            'vulnerability_count': 0,
            'risk_level': 'UNKNOWN'
        }
        
        # Démarrer le scan dans un thread séparé
        scan_thread = threading.Thread(
            target=run_scan,
            args=(scan_id, target, scan_type, max_depth, max_threads)
        )
        scan_thread.daemon = True
        scan_thread.start()
        
        return jsonify({
            'scan_id': scan_id,
            'message': 'Scan started successfully'
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

def run_scan(scan_id, target, scan_type, max_depth, max_threads):
    try:
        # Vérifier que le scan existe dans active_scans
        if scan_id not in active_scans:
            print(f"Error: Scan ID {scan_id} not found in active_scans")
            return
        
        # Mettre à jour le statut initial
        active_scans[scan_id]['status'] = 'running'
        active_scans[scan_id]['progress'] = 5
        active_scans[scan_id]['current_phase'] = 'Initializing scanner...'
        
        # Configurer le scanner selon le type de scan
        aggressive = scan_type in ['full', 'sqli', 'xss']
        
        # Adjust scan parameters based on scan type
        if scan_type == 'passive':
            max_depth = min(max_depth, 2)  # Limit depth for passive scans
            max_threads = min(max_threads, 5)  # Limit threads for passive scans
        elif scan_type == 'sensitive':
            aggressive = False  # Don't run aggressive tests for sensitive-only scans
        
        scanner = EnhancedWebSecurityScanner(
            target_url=target,
            max_depth=max_depth,
            max_threads=max_threads,
            timeout=15,
            aggressive=aggressive
        )
        
        # Phase 1: Passive reconnaissance (only for full, passive, and sensitive scans)
        if scan_type in ['full', 'passive', 'sensitive']:
            active_scans[scan_id]['progress'] = 10
            active_scans[scan_id]['current_phase'] = 'Running passive reconnaissance...'
            scanner.passive_checks()
        
        # Phase 2: Common paths probing (only for full, passive, and sensitive scans)
        if scan_type in ['full', 'passive', 'sensitive']:
            active_scans[scan_id]['progress'] = 20 if scan_type in ['passive', 'sensitive'] else 25
            active_scans[scan_id]['current_phase'] = 'Probing common paths...'
            scanner.probe_common_paths()
        
        # Phase 3: Crawling (run for all except passive)
        if scan_type != 'passive':
            if scan_type in ['sqli', 'xss']:
                active_scans[scan_id]['progress'] = 10  # Start from 10% for sqli/xss
                active_scans[scan_id]['current_phase'] = 'Crawling website...'
            else:
                active_scans[scan_id]['progress'] = 35
                active_scans[scan_id]['current_phase'] = 'Crawling website...'
            scanner.crawl(scanner.root)
            # After crawling, update progress
            if scan_type in ['sqli', 'xss']:
                active_scans[scan_id]['progress'] = 35  # Update to 35% after crawling
        else:
            # For passive scans, just visit the root URL
            scanner.visited.add(scanner.root)
            scanner.report['discovered_urls'].append({
                'url': scanner.root,
                'status_code': 200,
                'content_type': 'text/html',
                'size': 0
            })
        
        # Phase 4: Active scanning (run based on scan type)
        urls_to_scan = list(scanner.visited) if scan_type != 'passive' else [scanner.root]
        if scanner.root not in urls_to_scan:
            urls_to_scan.insert(0, scanner.root)
        
        # Scan URLs with progress updates
        total_urls = len(urls_to_scan)
        # Set initial progress based on what was skipped
        if scan_type in ['sqli', 'xss']:
            active_scans[scan_id]['progress'] = 35  # Started from crawling
        else:
            active_scans[scan_id]['progress'] = 50
        
        # Set phase message based on scan type
        phase_messages = {
            'full': 'Testing URLs for vulnerabilities...',
            'passive': 'Analyzing passive data...',
            'sqli': 'Testing for SQL injection vulnerabilities...',
            'xss': 'Testing for XSS vulnerabilities...',
            'sensitive': 'Scanning for sensitive information...'
        }
        active_scans[scan_id]['current_phase'] = phase_messages.get(scan_type, 'Testing URLs...')
        
        # Scan each URL based on scan_type
        for i, url in enumerate(urls_to_scan):
            try:
                response = scanner.session.get(url, timeout=scanner.timeout, verify=False)
                if response:
                    # Check security headers (for full, passive, and sensitive scans only)
                    if scan_type in ['full', 'passive', 'sensitive']:
                        scanner.analyze_headers(url, response.headers)
                    
                    # Check sensitive information (for sensitive and full scans)
                    if scan_type in ['sensitive', 'full']:
                        scanner.check_sensitive_info(url, response.text)
                    
                    # Run SQL injection tests (for sqli and full scans)
                    if scan_type in ['sqli', 'full']:
                        scanner.check_sql_injection(url)
                    
                    # Run XSS tests (for xss and full scans)
                    if scan_type in ['xss', 'full']:
                        scanner.check_xss(url)
                    
                    import time
                    time.sleep(0.1)  # Rate limiting
            except Exception:
                pass
            
            # Update progress based on scan type and starting point
            if scan_type in ['sqli', 'xss']:
                # Started at 35%, go to 85%
                progress = 35 + int((i + 1) / total_urls * 50)
            elif scan_type == 'passive':
                # Started at 20%, go to 80%
                progress = 20 + int((i + 1) / total_urls * 60)
            else:
                # Started at 50%, go to 80%
                progress = 50 + int((i + 1) / total_urls * 30)
            
            active_scans[scan_id]['progress'] = progress
            active_scans[scan_id]['current_phase'] = f'Testing URL {i+1}/{total_urls}: {url[:50]}...'
        
        # Generate final summary
        scanner.generate_summary()
        active_scans[scan_id]['progress'] = 85
        active_scans[scan_id]['current_phase'] = 'Generating report...'
        
        # Get the final report
        report = scanner.report
        
        # Add scan type to report
        report['scan_config']['scan_type'] = scan_type
        if 'summary' in report and report['summary']:
            report['summary']['scan_type'] = scan_type
        
        # Sauvegarder le rapport
        filename = f"scan_{scan_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        # Mettre à jour les informations du scan
        active_scans[scan_id].update({
            'status': 'completed',
            'progress': 100,
            'current_phase': 'Scan completed successfully',
            'end_time': datetime.now().isoformat(),
            'report_file': filename,
            'summary': report.get('summary', {}),
            'vulnerability_count': report.get('summary', {}).get('total_vulnerabilities', 0),
            'risk_level': report.get('summary', {}).get('risk_level', 'UNKNOWN')
        })
        
    except Exception as e:
        import traceback
        error_trace = traceback.format_exc()
        print(f"Error in scan {scan_id}: {error_trace}")
        
        # Vérifier que le scan existe avant de le mettre à jour
        if scan_id in active_scans:
            active_scans[scan_id].update({
                'status': 'error',
                'error_message': str(e),
                'current_phase': f'Error: {str(e)}',
                'end_time': datetime.now().isoformat()
            })
        else:
            print(f"Error: Cannot update scan {scan_id} - not found in active_scans")

@app.route('/api/scan/<scan_id>/status')
def get_scan_status(scan_id):
    scan_info = active_scans.get(scan_id)
    if not scan_info:
        return jsonify({'error': 'Scan not found'}), 404
    
    return jsonify(scan_info)

@app.route('/api/scans')
def get_all_scans():
    scans = []
    for scan_id, scan_info in active_scans.items():
        scans.append({
            'scan_id': scan_id,
            **scan_info
        })
    
    # Trier par date de début (plus récent en premier)
    scans.sort(key=lambda x: x.get('start_time', ''), reverse=True)
    
    return jsonify(scans)

@app.route('/api/scan/<scan_id>/report')
def get_scan_report(scan_id):
    scan_info = active_scans.get(scan_id)
    if not scan_info:
        return jsonify({'error': 'Scan not found'}), 404
    
    if scan_info['status'] != 'completed':
        return jsonify({'error': 'Scan not completed'}), 400
    
    report_file = scan_info.get('report_file')
    if not report_file:
        return jsonify({'error': 'Report file not found'}), 404
    
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], report_file)
    
    try:
        with open(filepath, 'r', encoding='utf-8') as f:
            report_data = json.load(f)
        
        return jsonify(report_data)
    
    except Exception as e:
        return jsonify({'error': f'Error loading report: {str(e)}'}), 500

@app.route('/api/scan/<scan_id>/download')
def download_report(scan_id):
    scan_info = active_scans.get(scan_id)
    if not scan_info:
        return jsonify({'error': 'Scan not found'}), 404
    
    if scan_info['status'] != 'completed':
        return jsonify({'error': 'Scan not completed'}), 400
    
    report_file = scan_info.get('report_file')
    if not report_file:
        return jsonify({'error': 'Report file not found'}), 404
    
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], report_file)
    
    return send_file(
        filepath,
        as_attachment=True,
        download_name=f"security_scan_report_{scan_id}.json",
        mimetype='application/json'
    )

@app.route('/api/scan/<scan_id>/delete', methods=['DELETE'])
def delete_scan(scan_id):
    if scan_id in active_scans:
        # Supprimer le fichier de rapport s'il existe
        scan_info = active_scans[scan_id]
        report_file = scan_info.get('report_file')
        if report_file:
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], report_file)
            if os.path.exists(filepath):
                os.remove(filepath)
        
        # Supprimer du stockage
        del active_scans[scan_id]
        
        return jsonify({'message': 'Scan deleted successfully'})
    
    return jsonify({'error': 'Scan not found'}), 404

@app.route('/api/stats')
def get_scan_stats():
    """Get overall scan statistics."""
    total_scans = len(active_scans)
    completed_scans = len([s for s in active_scans.values() if s.get('status') == 'completed'])
    running_scans = len([s for s in active_scans.values() if s.get('status') == 'running'])
    error_scans = len([s for s in active_scans.values() if s.get('status') == 'error'])
    
    # Calculate vulnerability statistics
    total_vulnerabilities = sum(s.get('vulnerability_count', 0) for s in active_scans.values())
    
    # Risk level distribution
    risk_levels = {}
    for scan in active_scans.values():
        risk_level = scan.get('risk_level', 'UNKNOWN')
        risk_levels[risk_level] = risk_levels.get(risk_level, 0) + 1
    
    return jsonify({
        'total_scans': total_scans,
        'completed_scans': completed_scans,
        'running_scans': running_scans,
        'error_scans': error_scans,
        'total_vulnerabilities': total_vulnerabilities,
        'risk_level_distribution': risk_levels
    })

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)